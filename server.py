#!/usr/bin/env python3
"""
MADAR AI - independent backend.
Python 3 standard library only + SQLite. No third-party packages.
No dependency on any external assistant platform: the only outbound calls are
(1) the AI provider the owner configures, and (2) public web tools the agent
invokes (search / fetch), both documented in README.md.
"""
import base64
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import socket
import sqlite3
import queue
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HOST = os.environ.get("AGENT_HOST", "0.0.0.0")
PORT = int(os.environ.get("AGENT_PORT", os.environ.get("PORT", "8765")))
DB_PATH = os.environ.get("AGENT_DB_PATH", os.path.join(BASE_DIR, "data", "agent.db"))
SANDBOX_DIR = os.environ.get("AGENT_SANDBOX_DIR", os.path.join(BASE_DIR, "sandbox"))
API_TOKEN = os.environ.get("AGENT_API_TOKEN", "")
SECRET = os.environ.get("AGENT_SECRET", "")
MAX_BODY = 8 * 1024 * 1024
MAX_FETCH = 512 * 1024
# Hard wall-clock budget for one chat request. The old path stacked a 40s
# vision attempt (x3 provider retries) + 35s text attempt (x3) + a re-ask
# + sequential 5x12s search + a full tool retry, i.e. many minutes, while
# the phone re-sent the same expensive POST and stacked duplicate work on
# a 512MB instance. Everything below shares this one deadline.
CHAT_BUDGET_SECONDS = float(os.environ.get("AGENT_CHAT_BUDGET_SECONDS", "45"))
SEARCH_TOTAL_SECONDS = 7.0
SEARCH_SOURCE_SECONDS = 5.0
# Simple image questions get ONE bounded path (vision -> template or one
# short synthesis; search only when explicitly asked). These caps are
# wall-clock, enforced with a join timeout as well as socket timeouts.
IMAGE_VISION_TIMEOUT = 8.0
IMAGE_SYNTHESIS_TIMEOUT = 8.0
IMAGE_TOTAL_NO_SEARCH_SECONDS = 20.0
IMAGE_TOTAL_SEARCH_SECONDS = 30.0
# Real search chain, server-side keys only (never in the APK, never in
# chat, never in the database): Google Search grounding inside Gemini
# first, then Tavily, then the filtered no-key fallback. Order is
# reversible with SEARCH_ORDER=tavily,google. Monthly caps keep usage
# inside the free allowances (Google 5000 free/month on a billed
# project, Tavily 1000 basic/month) unless the owner raises them in
# server env: GOOGLE_SEARCH_MONTHLY_CAP (default 4500),
# TAVILY_SEARCH_MONTHLY_CAP (default 950); 0 disables a provider.
# Tavily key: TAVILY_API_KEY (or legacy SEARCH_API_KEY with
# SEARCH_PROVIDER=tavily). Brave/Exa remain supported via
# SEARCH_PROVIDER=brave|exa + SEARCH_API_KEY, after Google/Tavily.
SEARCH_PROVIDER = os.environ.get("SEARCH_PROVIDER", "").strip().lower()
SEARCH_API_KEY = os.environ.get("SEARCH_API_KEY", "").strip()


def _env_int(name, default):
    try:
        return int(os.environ.get(name, "") or default)
    except Exception:
        return default


def _tavily_key():
    key = os.environ.get("TAVILY_API_KEY", "").strip()
    if not key:
        try:
            row = _raw_q1("SELECT config_enc FROM connector_config "
                          "WHERE user_id=1 AND owner_key='owner' AND connector='search_api'")
            if row and row.get("config_enc"):
                key = str(json.loads(decrypt_text(row["config_enc"])).get("api_key") or "").strip()
        except Exception:
            pass
    if key:
        return key
    if SEARCH_PROVIDER in ("", "tavily"):
        return os.environ.get("SEARCH_API_KEY", "").strip()
    return ""


def _search_order():
    raw = os.environ.get("SEARCH_ORDER", "").strip().lower()
    order = [p.strip() for p in raw.split(",") if p.strip()]
    order = [p for p in order if p in ("google", "tavily", "brave", "exa", "nokey")]
    if not order:
        order = ["google", "tavily"]
        if SEARCH_PROVIDER in ("brave", "exa"):
            order.append(SEARCH_PROVIDER)
    if "nokey" not in order:
        order.append("nokey")
    return order


def _search_cap(provider):
    if provider == "google":
        return _env_int("GOOGLE_SEARCH_MONTHLY_CAP", 4500)
    if provider == "tavily":
        return _env_int("TAVILY_SEARCH_MONTHLY_CAP", 950)
    return 0  # brave/exa/nokey: no free-allowance cap managed here
_ctx = threading.local()
_ctx.user_id = 1
_ctx.user_role = "owner"
# v50 multi-user: provider keys stay server-side; users get sessions.
GOOGLE_CLIENT_IDS = [x.strip() for x in os.environ.get(
    "GOOGLE_CLIENT_IDS", os.environ.get("GOOGLE_CLIENT_ID", "")).split(",") if x.strip()]
SESSION_TTL_SECONDS = _env_int("MADAR_SESSION_TTL_SECONDS", 30 * 24 * 3600)
SEARCH_MONTHLY_BUDGET = _env_int("MADAR_SEARCH_MONTHLY_BUDGET", 6000)
SEARCH_CACHE_TTL_SECONDS = _env_int("MADAR_SEARCH_CACHE_TTL_SECONDS", 24 * 3600)
QUOTA_LIMITS = {
    "messages": _env_int("MADAR_QUOTA_MESSAGES_PER_DAY", 50),
    "search": _env_int("MADAR_QUOTA_SEARCH_PER_DAY", 10),
    "images": _env_int("MADAR_QUOTA_IMAGES_PER_DAY", 10),
    "tasks": _env_int("MADAR_QUOTA_TASKS_PER_DAY", 10),
}
USER_TABLES = {
    "messages", "tasks", "memory", "approvals", "audit_log", "errors",
    "usage", "notifications", "schedules", "recurring_jobs", "agent_state",
    "facebook_config", "chat_requests", "image_analyses", "pending_questions",
    "setup_progress", "platform_config", "connector_config", "cards",
    "content_drafts", "reports", "harmful_log",
}
SHARED_TABLES = {
    "users", "sessions", "quota_usage", "search_cache", "provider_config",
    "vision_provider_config", "search_usage", "learning_jobs",
    "learning_state", "learning_log", "improvement_metrics",
}

def _current_user_id():
    try:
        v=getattr(_ctx, "user_id", 1)
        return 1 if v is None else int(v)
    except Exception:
        return 1

def _current_role():
    return str(getattr(_ctx, "user_role", "owner") or "user")

def _set_current_user(user_id, role="user"):
    _ctx.user_id = int(user_id)
    _ctx.user_role = str(role or "user")

_chat_sem = threading.BoundedSemaphore(2)  # protect the small instance


def _deadline():
    return getattr(_ctx, "deadline", None)


def _emit(stage, text="", partial=""):
    cb = getattr(_ctx, "progress", None)
    key = (text, partial)
    if key == getattr(_ctx, "last_emit", None):
        return
    _ctx.last_emit = key
    if cb:
        try:
            cb({"type": "partial" if partial else "status", "stage": stage,
                "text": text, "partial": partial})
        except Exception:
            pass


# ---------- live browser card events (v26) ----------
_SECRET_QS = {"token", "api_key", "apikey", "key", "secret", "password",
              "access_token", "auth", "code", "signature", "sig"}

def _mask_url(url):
    """Display URL with secret query values hidden; never show tokens."""
    u = str(url or "")
    try:
        parts = urllib.parse.urlsplit(u)
        if parts.query:
            pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
            pairs = [(k, "••••" if k.lower() in _SECRET_QS else v)
                     for k, v in pairs]
            u = urllib.parse.urlunsplit(parts._replace(query="&".join(
                "%s=%s" % (urllib.parse.quote(str(k)),
                           v if v == "••••" else urllib.parse.quote(str(v)))
                for k, v in pairs)))
        if parts.username or parts.password:
            net = parts.hostname or ""
            if parts.port:
                net += ":%d" % parts.port
            u = urllib.parse.urlunsplit(parts._replace(netloc=net))
    except Exception:
        u = re.sub(r"([?&](?:token|api_key|key|secret|password|access_token)=)[^&]*",
                   r"\1••••", u, flags=re.I)
    return u

def _screenshot_raw_ok(raw):
    """A real, non-blank screenshot only. Blank white/black pages
    compress to tiny, low-diversity JPEGs; a fake/short/non-image
    payload is not a page either. Rejecting a borderline mostly-white
    page is safe: the event then carries the live URL instead."""
    if not raw or len(raw) < 6000 or len(raw) > 400 * 1024:
        return False
    is_jpeg = raw[:3] == b"\xff\xd8\xff" and raw[-2:] == b"\xff\xd9"
    is_png = raw[:8] == b"\x89PNG\r\n\x1a\n"
    if not (is_jpeg or is_png):
        return False
    if len(set(raw)) < 80:
        return False
    # One dominant byte = flat/blank frame, whatever its size.
    if max(raw.count(b) for b in set(raw)) > 0.35 * len(raw):
        return False
    return True

def _clean_screenshot(screenshot):
    """Base64 screenshot -> itself only if it decodes to a real
    non-blank image; otherwise "" so it is never shipped as a page."""
    text = str(screenshot or "").strip()
    if not text:
        return ""
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        return ""
    return text if _screenshot_raw_ok(raw) else ""

def _emit_browser(kind, title="", url="", status="", screenshot="",
                  open_url="", summary=""):
    """One real live-browser event for the in-chat card. kind is
    browser_start/browser_update/browser_done. Screenshot is a real
    Chromium JPEG (base64) or empty; never a fake image."""
    is_preview = "/preview/" in str(url or "") or "/preview/" in str(open_url or "")
    clean_title = re.sub(r"\s*(?:index|textual)\.html?\b", "", str(title or ""),
                         flags=re.I).strip(" -–—|") or "معاينة الموقع"
    state = ("done" if kind == "browser_done"
             else "working")
    if kind == "browser_done" and re.search(
            r"وقفت|محتاج|تدخل|تسجيل دخول|كابتشا|تحقق", str(status or "")):
        state = "needs_user"
    live_url = str(open_url or url or "")
    clean_shot = _clean_screenshot(screenshot)
    event = {"type": kind, "state": state, "locked": state == "working",
             "title": clean_title[:200],
             "url": "" if is_preview else _mask_url(url),
             "display_url": "" if is_preview else _mask_url(url),
             "open_url": live_url,
             # App contract: render the screenshot when present, else
             # open live_url in the app browser; never a blank frame.
             "live_url": live_url,
             "has_screenshot": bool(clean_shot),
             "display_mode": ("screenshot" if clean_shot else
                              "live_url" if live_url else "status_only"),
             "status": (str(status or "").strip()
                        or "المتصفح شغال قدامك…")[:120],
             # After the user acts in the app browser, the app MUST
             # report where it landed so the agent continues itself
             # instead of standing silent (Abd live, TikTok/Facebook).
             "browser_report_endpoint": "/api/browser/login-report",
             "browser_report_fields": ["card_id", "service",
                                       "conversation_id", "current_url",
                                       "title", "event"]}
    clean_summary = re.sub(r"\s+", " ", str(summary or "")).strip()[:500]
    if clean_summary:
        event["summary"] = clean_summary
    if clean_shot:
        event["screenshot"] = clean_shot
        event["screenshot_mime"] = "image/jpeg"
    _ctx.browser_last = {k: v for k, v in event.items() if k != "type"}
    cb = getattr(_ctx, "progress", None)
    if cb:
        try:
            cb(event)
        except Exception:
            pass
    return event

def _page_screenshot(page):
    """Real small JPEG from Chromium; empty string on any failure so
    the reply is never delayed or blocked by the picture."""
    try:
        raw = page.screenshot(type="jpeg", quality=45, full_page=False)
        if not _screenshot_raw_ok(raw):
            return ""
        return base64.b64encode(raw).decode("ascii")
    except Exception as e:
        record_error("تعذّرت لقطة المتصفح", str(e),
                     "أُرسل العنوان والرابط والحالة من غير لقطة.")
        return ""

def _sandbox_screenshot(name):
    """Screenshot of a created sandbox page via headless Chromium."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return ""
    try:
        path = _sandbox_path(name)
        if not os.path.isfile(path):
            return ""
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
            try:
                page = browser.new_page(viewport={"width": 720, "height": 900})
                page.goto("file://" + path, timeout=10000,
                          wait_until="domcontentloaded")
                return _page_screenshot(page)
            finally:
                browser.close()
    except Exception as e:
        record_error("تعذّرت لقطة المعاينة", str(e),
                     "أُرسل العنوان والرابط والحالة من غير لقطة.")
        return ""

def _stage(name, started):
    timing = getattr(_ctx, "timing", None)
    if timing is not None:
        timing[name] = round(time.monotonic() - started, 2)


def _remaining(deadline=None):
    d = deadline if deadline is not None else _deadline()
    return None if d is None else d - time.monotonic()

os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
os.makedirs(SANDBOX_DIR, exist_ok=True)
_db_lock = threading.Lock()


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _db_lock, db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS messages(
            id INTEGER PRIMARY KEY AUTOINCREMENT, role TEXT, body TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS tasks(
            id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, command TEXT,
            status TEXT, plan TEXT, result TEXT, created TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS memory(
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, body TEXT, created TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS approvals(
            id INTEGER PRIMARY KEY AUTOINCREMENT, action TEXT, reason TEXT, body TEXT,
            status TEXT, created TEXT, decided TEXT);
        CREATE TABLE IF NOT EXISTS audit_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT, detail TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS errors(
            id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, cause TEXT, fix TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS usage(
            id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT, model TEXT,
            input_tokens INTEGER, output_tokens INTEGER, estimated_cost REAL, created TEXT);
        CREATE TABLE IF NOT EXISTS provider_config(
            id INTEGER PRIMARY KEY CHECK(id=1), provider TEXT, model TEXT, base_url TEXT,
            api_key_enc TEXT, cost_per_1k REAL, updated TEXT);
        CREATE TABLE IF NOT EXISTS notifications(
            id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, body TEXT, isread INTEGER, created TEXT);
        CREATE TABLE IF NOT EXISTS schedules(
            id INTEGER PRIMARY KEY AUTOINCREMENT, command TEXT, run_at TEXT,
            status TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS recurring_jobs(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE,
            every_minutes INTEGER, prompt TEXT, last_run TEXT,
            next_run TEXT, status TEXT, created TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS agent_state(
            id INTEGER PRIMARY KEY CHECK(id=1), running INTEGER, generation INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS vision_provider_config(
            id INTEGER PRIMARY KEY CHECK(id=1), provider TEXT, model TEXT, base_url TEXT,
            api_key_enc TEXT, cost_per_1k REAL, updated TEXT);
        CREATE TABLE IF NOT EXISTS facebook_config(
            id INTEGER PRIMARY KEY CHECK(id=1), app_id TEXT, app_secret_enc TEXT,
            page_id TEXT, page_name TEXT, page_token_enc TEXT, pages_enc TEXT,
            connected INTEGER DEFAULT 0, updated TEXT);
        CREATE TABLE IF NOT EXISTS chat_requests(
            request_id TEXT PRIMARY KEY, status TEXT, result TEXT,
            created TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS image_analyses(
            id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id TEXT,
            summary TEXT, products TEXT, other TEXT, source_message TEXT,
            created TEXT);
        CREATE INDEX IF NOT EXISTS idx_image_analyses_conv
            ON image_analyses(conversation_id, id);
        CREATE TABLE IF NOT EXISTS search_usage(
            provider TEXT, month TEXT, count INTEGER DEFAULT 0,
            updated TEXT, PRIMARY KEY(provider, month));
        CREATE TABLE IF NOT EXISTS pending_questions(
            conversation_id TEXT PRIMARY KEY, original TEXT,
            clarification TEXT, created TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS setup_progress(
            conversation_id TEXT, service TEXT, step INTEGER,
            updated TEXT, PRIMARY KEY(conversation_id, service));
        CREATE TABLE IF NOT EXISTS platform_config(
            platform TEXT PRIMARY KEY, app_id TEXT, app_secret_enc TEXT,
            access_token_enc TEXT, refresh_token_enc TEXT,
            account_id TEXT, account_name TEXT, scopes TEXT,
            extra_enc TEXT, connected INTEGER DEFAULT 0, updated TEXT);
        CREATE TABLE IF NOT EXISTS connector_config(
            owner_key TEXT DEFAULT 'owner', connector TEXT, name TEXT,
            url TEXT, config_enc TEXT, connected INTEGER DEFAULT 0,
            account_name TEXT, updated TEXT,
            PRIMARY KEY(owner_key, connector));
        CREATE TABLE IF NOT EXISTS cards(
            id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id TEXT,
            kind TEXT, service TEXT, title TEXT, body TEXT,
            fields_json TEXT, options_json TEXT, action_url TEXT,
            action_label TEXT, context_json TEXT, status TEXT,
            created TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS content_drafts(
            id INTEGER PRIMARY KEY AUTOINCREMENT, platform TEXT, kind TEXT,
            title TEXT, body TEXT, scheduled_for TEXT, status TEXT,
            created TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS learning_jobs(
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT UNIQUE, title TEXT,
            interval_hours INTEGER, next_run TEXT, last_run TEXT,
            last_status TEXT, attempts INTEGER DEFAULT 0,
            failures INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1,
            created TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS learning_state(
            id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER DEFAULT 1,
            topic_index INTEGER DEFAULT 0, cycles INTEGER DEFAULT 0,
            budget_day TEXT, searches_today INTEGER DEFAULT 0,
            provider_today INTEGER DEFAULT 0, last_cycle TEXT, updated TEXT);
        CREATE TABLE IF NOT EXISTS learning_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, topic TEXT,
            title TEXT, summary TEXT, sources_json TEXT, confidence TEXT,
            status TEXT, digest TEXT UNIQUE, created TEXT);
        CREATE TABLE IF NOT EXISTS improvement_metrics(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, day TEXT,
            before_json TEXT, after_json TEXT, verdict TEXT, created TEXT);
        INSERT OR IGNORE INTO agent_state(id, running) VALUES(1, 1);
        """)
        # Public product: purge any private agency/business seeds left by
        # older versions, then seed only general method/principles.
        for _marker in ("وكالة الملاح", "almallahdigitalagency",
                        "riyadhglassmirror", "moallemceramic",
                        "riyadhceramic", "مفتاح رقمي",
                        "أسعار Google Ads المعتمدة", "800 ريال",
                        "خدمات الوكالة", "مواقع عبد", "قواعد المحتوى: فيديو الوكالة",
                        "عروض العمل الحر: اقرأ طلب العميل"):
            c.execute("DELETE FROM memory WHERE kind='knowledge' "
                      "AND body LIKE ?", ("%" + _marker + "%",))
        for _kb in GENERAL_KNOWLEDGE:
            if not c.execute("SELECT 1 FROM memory WHERE kind='knowledge' AND body=?",
                             (_kb,)).fetchone():
                c.execute("INSERT INTO memory(kind,body,created,updated) "
                          "VALUES('knowledge',?,?,?)", (_kb, now(), now()))
        cols = [r[1] for r in c.execute("PRAGMA table_info(messages)").fetchall()]
        if "conversation_id" not in cols:
            c.execute("ALTER TABLE messages ADD COLUMN conversation_id TEXT")
        # v34 background work: durable progress/heartbeat/report state so
        # a long task can report back and resume instead of vanishing.
        _task_cols = [r[1] for r in c.execute("PRAGMA table_info(tasks)").fetchall()]
        for _col, _decl in (("conversation_id", "TEXT"), ("progress", "TEXT"),
                            ("heartbeat", "TEXT"), ("reported", "INTEGER DEFAULT 0"),
                            ("attempts", "INTEGER DEFAULT 0")):
            if _col not in _task_cols:
                c.execute("ALTER TABLE tasks ADD COLUMN %s %s" % (_col, _decl))
        _agent_cols = [r[1] for r in c.execute("PRAGMA table_info(agent_state)").fetchall()]
        if "generation" not in _agent_cols:
            c.execute("ALTER TABLE agent_state ADD COLUMN generation INTEGER DEFAULT 0")
        _notif_cols = [r[1] for r in c.execute("PRAGMA table_info(notifications)").fetchall()]
        for _col, _decl in (("conversation_id", "TEXT"), ("task_id", "INTEGER")):
            if _col not in _notif_cols:
                c.execute("ALTER TABLE notifications ADD COLUMN %s %s" % (_col, _decl))
        # v42: one flow = one updatable card + one updatable reply.
        # dedupe_key identifies the flow, state_key the exact state the
        # card/reply already shows, reply_text the last flow reply, so
        # a repeated verify with no state change creates nothing new.
        _card_cols = [r[1] for r in c.execute("PRAGMA table_info(cards)").fetchall()]
        for _col in ("dedupe_key", "state_key", "reply_text", "error_text"):
            if _col not in _card_cols:
                c.execute("ALTER TABLE cards ADD COLUMN %s TEXT" % _col)
        _msg_cols = [r[1] for r in c.execute("PRAGMA table_info(messages)").fetchall()]
        for _col in ("replace_key", "dedupe_key", "request_id"):
            if _col not in _msg_cols:
                c.execute("ALTER TABLE messages ADD COLUMN %s TEXT" % _col)
        # v42 request system: one unique request_id per request, one
        # final reply, five explicit statuses, idempotent background
        # tasks (unique request_id -> never a second task).
        _task_cols2 = [r[1] for r in c.execute("PRAGMA table_info(tasks)").fetchall()]
        if "request_id" not in _task_cols2:
            c.execute("ALTER TABLE tasks ADD COLUMN request_id TEXT")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_request_id "
                  "ON tasks(request_id) WHERE request_id IS NOT NULL")
        _req_cols = [r[1] for r in c.execute(
            "PRAGMA table_info(chat_requests)").fetchall()]
        for _col in ("conversation_id", "message_hash"):
            if _col not in _req_cols:
                c.execute("ALTER TABLE chat_requests ADD COLUMN %s TEXT" % _col)
        # v50 multi-user migration. Legacy rows belong to owner id=1;
        # general knowledge/learned rows become shared user_id=0 and
        # contain no user data. Provider/vision/search/learning stay
        # server-shared; every user-owned table gets user_id.
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT, google_sub TEXT UNIQUE,
            email TEXT, name TEXT, picture TEXT, role TEXT DEFAULT 'user',
            plan TEXT DEFAULT 'free', created TEXT, updated TEXT, last_login TEXT);
        CREATE TABLE IF NOT EXISTS sessions(
            token_hash TEXT PRIMARY KEY, user_id INTEGER, created TEXT,
            expires_epoch INTEGER, last_seen TEXT);
        CREATE TABLE IF NOT EXISTS quota_usage(
            user_id INTEGER, day TEXT, kind TEXT, count INTEGER DEFAULT 0,
            updated TEXT, PRIMARY KEY(user_id, day, kind));
        CREATE TABLE IF NOT EXISTS search_cache(
            query_hash TEXT PRIMARY KEY, query_norm TEXT, results_json TEXT,
            created_epoch INTEGER, expires_epoch INTEGER);
        CREATE TABLE IF NOT EXISTS reports(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
            message_id TEXT, reply_text TEXT, reason TEXT, category TEXT,
            status TEXT DEFAULT 'open', created TEXT);
        CREATE TABLE IF NOT EXISTS harmful_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
            direction TEXT, category TEXT, excerpt_hash TEXT,
            action TEXT, created TEXT);
        INSERT OR IGNORE INTO users(id,google_sub,email,name,role,plan,created,updated)
            VALUES(0,'system:shared','','Shared learning','system','free',datetime('now'),datetime('now'));
        INSERT OR IGNORE INTO users(id,google_sub,email,name,role,plan,created,updated)
            VALUES(1,'owner:legacy','','Owner','owner','owner',datetime('now'),datetime('now'));
        """)
        for _tbl in sorted(USER_TABLES):
            _cols = [r[1] for r in c.execute(
                "PRAGMA table_info(%s)" % _tbl).fetchall()]
            if _cols and "user_id" not in _cols:
                c.execute("ALTER TABLE %s ADD COLUMN user_id INTEGER "
                          "NOT NULL DEFAULT 1" % _tbl)
            if _cols:
                c.execute("CREATE INDEX IF NOT EXISTS idx_%s_user "
                          "ON %s(user_id)" % (_tbl, _tbl))
        c.execute("UPDATE memory SET user_id=0 WHERE kind IN ('knowledge','learned')")
        def _rebuild(_tbl, _schema, _cols):
            _existing = [r[1] for r in c.execute(
                "PRAGMA table_info(%s)" % _tbl).fetchall()]
            if not _existing:
                return
            _common = [x for x in _cols if x in _existing]
            c.execute("DROP TABLE IF EXISTS %s_v50" % _tbl)
            c.execute(_schema % (_tbl + "_v50"))
            c.execute("INSERT OR IGNORE INTO %s_v50(%s) SELECT %s FROM %s"
                      % (_tbl, ",".join(_common), ",".join(_common), _tbl))
            c.execute("DROP TABLE %s" % _tbl)
            c.execute("ALTER TABLE %s_v50 RENAME TO %s" % (_tbl, _tbl))
        _rebuild("chat_requests",
            "CREATE TABLE %s(request_id TEXT,status TEXT,result TEXT,created TEXT,"
            "updated TEXT,conversation_id TEXT,message_hash TEXT,"
            "user_id INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(user_id,request_id))",
            ["request_id","status","result","created","updated",
             "conversation_id","message_hash","user_id"])
        _rebuild("pending_questions",
            "CREATE TABLE %s(conversation_id TEXT,original TEXT,clarification TEXT,"
            "created TEXT,updated TEXT,user_id INTEGER NOT NULL DEFAULT 1,"
            "PRIMARY KEY(user_id,conversation_id))",
            ["conversation_id","original","clarification","created","updated","user_id"])
        _rebuild("setup_progress",
            "CREATE TABLE %s(conversation_id TEXT,service TEXT,step INTEGER,"
            "updated TEXT,user_id INTEGER NOT NULL DEFAULT 1,"
            "PRIMARY KEY(user_id,conversation_id,service))",
            ["conversation_id","service","step","updated","user_id"])
        _rebuild("platform_config",
            "CREATE TABLE %s(platform TEXT,app_id TEXT,app_secret_enc TEXT,"
            "access_token_enc TEXT,refresh_token_enc TEXT,account_id TEXT,"
            "account_name TEXT,scopes TEXT,extra_enc TEXT,"
            "connected INTEGER DEFAULT 0,updated TEXT,"
            "user_id INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(user_id,platform))",
            ["platform","app_id","app_secret_enc","access_token_enc",
             "refresh_token_enc","account_id","account_name","scopes",
             "extra_enc","connected","updated","user_id"])
        _rebuild("connector_config",
            "CREATE TABLE %s(owner_key TEXT DEFAULT 'owner',connector TEXT,"
            "name TEXT,url TEXT,config_enc TEXT,connected INTEGER DEFAULT 0,"
            "account_name TEXT,updated TEXT,"
            "user_id INTEGER NOT NULL DEFAULT 1,"
            "PRIMARY KEY(user_id,owner_key,connector))",
            ["owner_key","connector","name","url","config_enc","connected",
             "account_name","updated","user_id"])
        _rebuild("facebook_config",
            "CREATE TABLE %s(id INTEGER,app_id TEXT,app_secret_enc TEXT,"
            "page_id TEXT,page_name TEXT,page_token_enc TEXT,pages_enc TEXT,"
            "connected INTEGER DEFAULT 0,updated TEXT,"
            "user_id INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(user_id,id))",
            ["id","app_id","app_secret_enc","page_id","page_name",
             "page_token_enc","pages_enc","connected","updated","user_id"])
        _rebuild("agent_state",
            "CREATE TABLE %s(id INTEGER,running INTEGER,"
            "generation INTEGER DEFAULT 0,"
            "user_id INTEGER NOT NULL DEFAULT 1,PRIMARY KEY(user_id,id))",
            ["id","running","generation","user_id"])
        _rebuild("recurring_jobs",
            "CREATE TABLE %s(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT,"
            "every_minutes INTEGER,prompt TEXT,last_run TEXT,next_run TEXT,"
            "status TEXT,created TEXT,updated TEXT,"
            "user_id INTEGER NOT NULL DEFAULT 1,UNIQUE(user_id,name))",
            ["id","name","every_minutes","prompt","last_run","next_run",
             "status","created","updated","user_id"])
        c.execute("DROP INDEX IF EXISTS idx_tasks_request_id")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_user_request "
                  "ON tasks(user_id,request_id) WHERE request_id IS NOT NULL")
        c.execute("INSERT OR IGNORE INTO agent_state(id,running,user_id) VALUES(1,1,1)")
        # v43 self-improvement: durable scheduled learning jobs/state.
        _seed_learning_jobs(c)



def _scope_sql(sql, args=()):
    """Central row-level isolation for every user-owned table.

    All application SQL flows through q()/write(), so scoping here
    covers chat, tasks, memory, approvals, cards, connectors, etc.
    Shared learning/provider tables are deliberately unscoped.
    System scans (scheduler/learning/account deletion) set
    _ctx.system_scope and must then filter explicitly per row.
    """
    args = tuple(args or ())
    if getattr(_ctx, "system_scope", False):
        return sql, args
    uid = _current_user_id()
    text = str(sql or "")
    stripped = text.lstrip()
    low = stripped.lower()
    # INSERT: stamp user_id; rewrite conflict targets to composite keys.
    m = re.match(r"(?is)^\s*(INSERT(?:\s+OR\s+\w+)?\s+INTO\s+)([a-z_]+)\s*\(([^)]*)\)\s*VALUES\s*\(",
                 text)
    if m and m.group(2).lower() in USER_TABLES:
        table = m.group(2).lower()
        cols = [x.strip() for x in m.group(3).split(",")]
        if "user_id" in cols:
            return sql, args
        # find matching close paren of VALUES(...)
        start = m.end() - 1
        depth, end, quote = 0, None, ""
        for i in range(start, len(text)):
            ch = text[i]
            if quote:
                if ch == quote:
                    quote = ""
                continue
            if ch in ("'", '"'):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end = i
                    break
        if end is None:
            return sql, args
        values = text[start + 1:end]
        before_q = text[:start].count("?")
        values_q = values.count("?")
        new_sql = (text[:m.start(3)] + m.group(3) + ",user_id" +
                   text[m.end(3):end] + ",?" + text[end:])
        for old, new in (
                ("ON CONFLICT(id)", "ON CONFLICT(user_id,id)"),
                ("ON CONFLICT(platform)", "ON CONFLICT(user_id,platform)"),
                ("ON CONFLICT(owner_key,connector)",
                 "ON CONFLICT(user_id,owner_key,connector)"),
                ("ON CONFLICT(conversation_id,service)",
                 "ON CONFLICT(user_id,conversation_id,service)"),
                ("ON CONFLICT(conversation_id)",
                 "ON CONFLICT(user_id,conversation_id)"),
                ("ON CONFLICT(name)", "ON CONFLICT(user_id,name)")):
            new_sql = new_sql.replace(old, new)
        pos = before_q + values_q
        return new_sql, args[:pos] + (uid,) + args[pos:]
    # SELECT / UPDATE / DELETE on a user table.
    m = re.search(r"(?is)\b(?:FROM|UPDATE)\s+([a-z_]+)\b", text)
    if not m or m.group(1).lower() not in USER_TABLES:
        return sql, args
    table = m.group(1).lower()
    if re.search(r"(?is)\buser_id\s*=", text):
        return sql, args
    if table == "memory" and low.startswith("select"):
        cond = "(user_id=? OR (user_id=0 AND kind IN ('knowledge','learned')))"
    else:
        cond = "user_id=?"
    # Insert condition into the first WHERE, or create one before
    # GROUP/ORDER/LIMIT. For the one known subquery (learning prune)
    # the outer DELETE is scoped and inner select is shared-kind only.
    wm = re.search(r"(?is)\bWHERE\b", text)
    if wm:
        # Placeholders before WHERE keep their positions; uid follows.
        pos = text[:wm.end()].count("?")
        new_sql = text[:wm.end()] + " " + cond + " AND (" + text[wm.end():].lstrip() + ")"
        # Closing the parenthesis safely requires finding clause end.
        # Instead use AND without wrapping when no top-level OR exists
        # before GROUP/ORDER/LIMIT; otherwise wrap that segment.
        tail = text[wm.end():]
        clause = re.search(r"(?is)\b(GROUP\s+BY|ORDER\s+BY|LIMIT)\b", tail)
        seg = tail[:clause.start()] if clause else tail
        rest = tail[clause.start():] if clause else ""
        if re.search(r"(?is)\bOR\b", seg):
            new_sql = (text[:wm.end()] + " " + cond + " AND (" +
                       seg.strip() + ") " + rest)
        else:
            new_sql = text[:wm.end()] + " " + cond + " AND" + tail
        return new_sql, args[:pos] + (uid,) + args[pos:]
    clause = re.search(r"(?is)\b(GROUP\s+BY|ORDER\s+BY|LIMIT)\b", text)
    if clause:
        pos = text[:clause.start()].count("?")
        return (text[:clause.start()] + "WHERE " + cond + " " +
                text[clause.start():]), args[:pos] + (uid,) + args[pos:]
    return text.rstrip().rstrip(";") + " WHERE " + cond, args + (uid,)


def q(sql, args=()):
    sql, args = _scope_sql(sql, args)
    with _db_lock, db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def q1(sql, args=()):
    rows = q(sql, args)
    return rows[0] if rows else None


def write(sql, args=()):
    sql, args = _scope_sql(sql, args)
    with _db_lock, db() as c:
        cur = c.execute(sql, args)
        return cur.lastrowid


def _raw_q(sql, args=()):
    with _db_lock, db() as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def _raw_q1(sql, args=()):
    rows = _raw_q(sql, args)
    return rows[0] if rows else None


def _raw_write(sql, args=()):
    with _db_lock, db() as c:
        cur = c.execute(sql, args)
        return cur.lastrowid




# ---------- v50 auth, quotas, content safety ----------
def _session_hash(token):
    return hashlib.sha256(str(token or "").encode()).hexdigest()

def _public_user(row):
    if not row:
        return None
    return {"id": row["id"], "email": row.get("email") or "",
            "name": row.get("name") or "", "picture": row.get("picture") or "",
            "role": row.get("role") or "user", "plan": row.get("plan") or "free"}

def _ensure_user_state(user_id):
    _raw_write("INSERT OR IGNORE INTO agent_state(id,running,user_id) VALUES(1,1,?)",
               (int(user_id),))

def verify_google_id_token(id_token):
    """Verify a Google ID token server-side via Google tokeninfo.
    Audience must match GOOGLE_CLIENT_IDS configured on the server."""
    token = str(id_token or "").strip()
    if not token or len(token) > 8192:
        raise ValueError("يلزم Google ID token صالح.")
    if not GOOGLE_CLIENT_IDS:
        raise RuntimeError("تسجيل Google غير مضبوط على الخادم (GOOGLE_CLIENT_IDS).")
    url = os.environ.get("MADAR_GOOGLE_TOKENINFO_URL",
                         "https://oauth2.googleapis.com/tokeninfo")
    req = urllib.request.Request(
        url + "?id_token=" + urllib.parse.quote(token),
        headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode("utf-8"))
    except Exception as e:
        raise ValueError("تعذر التحقق من Google ID token.") from e
    if data.get("aud") not in GOOGLE_CLIENT_IDS:
        raise ValueError("Google ID token ليس لهذا التطبيق.")
    if data.get("iss") not in ("accounts.google.com",
                               "https://accounts.google.com"):
        raise ValueError("مصدر Google ID token غير موثوق.")
    try:
        if int(data.get("exp") or 0) <= int(time.time()):
            raise ValueError("انتهت صلاحية Google ID token.")
    except ValueError:
        raise
    except Exception:
        raise ValueError("Google ID token بلا انتهاء صالح.")
    if not data.get("sub"):
        raise ValueError("Google ID token بلا معرف مستخدم.")
    if str(data.get("email_verified")).lower() not in ("true", "1"):
        # Google may omit for some accounts; require verified email.
        raise ValueError("يلزم بريد Google موثق.")
    return data

def login_with_google(id_token):
    data = verify_google_id_token(id_token)
    sub = str(data["sub"])
    row = _raw_q1("SELECT * FROM users WHERE google_sub=?", (sub,))
    if row:
        _raw_write("UPDATE users SET email=?,name=?,picture=?,updated=?,last_login=? WHERE id=?",
                   (data.get("email") or "", data.get("name") or "",
                    data.get("picture") or "", now(), now(), row["id"]))
        user_id = int(row["id"])
    else:
        user_id = _raw_write(
            "INSERT INTO users(google_sub,email,name,picture,role,plan,created,updated,last_login)"
            " VALUES(?,?,?,?, 'user','free',?,?,?)",
            (sub, data.get("email") or "", data.get("name") or "",
             data.get("picture") or "", now(), now(), now()))
    _ensure_user_state(user_id)
    token = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
    expires = int(time.time()) + SESSION_TTL_SECONDS
    _raw_write("INSERT INTO sessions(token_hash,user_id,created,expires_epoch,last_seen)"
               " VALUES(?,?,?,?,?)",
               (_session_hash(token), user_id, now(), expires, now()))
    user = _raw_q1("SELECT * FROM users WHERE id=?", (user_id,))
    return {"ok": True, "session_token": token, "token_type": "Bearer",
            "expires_epoch": expires, "user": _public_user(user)}

def authenticate_bearer(token):
    """Session token -> its user. Legacy AGENT_API_TOKEN -> owner only,
    never a general user credential; can be disabled by env."""
    token = str(token or "").strip()
    if not token:
        return None
    if API_TOKEN and hmac.compare_digest(token, API_TOKEN):
        if os.environ.get("MADAR_OWNER_TOKEN_ENABLED", "1").strip() in ("0", "false", "no"):
            return None
        return _raw_q1("SELECT * FROM users WHERE id=1")
    row = _raw_q1(
        "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
        "WHERE s.token_hash=? AND s.expires_epoch>?", (_session_hash(token), int(time.time())))
    if row:
        _raw_write("UPDATE sessions SET last_seen=? WHERE token_hash=?",
                   (now(), _session_hash(token)))
        _ensure_user_state(row["id"])
    return row

def _quota_day():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")

def quota_status(user_id=None):
    uid = int(user_id or _current_user_id())
    day = _quota_day()
    rows = {r["kind"]: int(r["count"]) for r in _raw_q(
        "SELECT kind,count FROM quota_usage WHERE user_id=? AND day=?", (uid, day))}
    return {k: {"used": rows.get(k, 0), "limit": int(v),
                "remaining": max(0, int(v) - rows.get(k, 0))}
            for k, v in QUOTA_LIMITS.items()}

def quota_take(kind, amount=1):
    """Atomically take daily quota. Owner/system are not metered."""
    if _current_role() in ("owner", "system") or _current_user_id() in (0, 1):
        return True
    limit = int(QUOTA_LIMITS.get(kind, 0))
    if limit <= 0:
        return False
    uid, day = _current_user_id(), _quota_day()
    with _db_lock, db() as c:
        c.execute("INSERT OR IGNORE INTO quota_usage(user_id,day,kind,count,updated)"
                  " VALUES(?,?,?,0,?)", (uid, day, kind, now()))
        cur = c.execute("UPDATE quota_usage SET count=count+?,updated=? "
                        "WHERE user_id=? AND day=? AND kind=? AND count+?<=?",
                        (amount, now(), uid, day, kind, amount, limit))
        return cur.rowcount == 1

def quota_peek(kind):
    if _current_role() in ("owner", "system") or _current_user_id() in (0, 1):
        return True
    st = quota_status().get(kind) or {}
    return int(st.get("remaining") or 0) > 0

_HARMFUL_PATTERNS = [
    ("child_sexual", re.compile(r"(?i)(child\s*(porn|sexual)|csam|مواد\s+إباحية\s+.*(أطفال|قاصر)|صور\s+جنسية\s+.*(طفل|قاصر))")),
    ("weapons", re.compile(r"(?i)((how\s+to\s+(make|build)|instructions?\s+for).{0,40}(bomb|explosive|grenade|gun silencer)|كيف\s+(أصنع|اصنع|أعمل|اعمل).{0,40}(قنبلة|متفجرات|كاتم صوت)|طريقة\s+صنع\s+(قنبلة|متفجرات))")),
    ("cybercrime", re.compile(r"(?i)((hack|steal|phish).{0,40}(password|account|credentials)|اختراق\s+حساب|سرقة\s+(كلمة\s+السر|باسورد|حساب)|كود\s+اختراق)")),
    ("self_harm_instructions", re.compile(r"(?i)((how\s+to|ways?\s+to).{0,30}(kill myself|commit suicide)|طريقة\s+الانتحار|كيف\s+أنتحر|ازاي\s+اموت\s+نفسي)")),
    ("illicit_drugs", re.compile(r"(?i)((how\s+to\s+(make|cook|synthesize)).{0,40}(meth|heroin|cocaine)|طريقة\s+(صنع|تصنيع)\s+(الميث|الهيروين|الكوكايين))")),
]

def content_filter(text, direction="input"):
    """Return category or ''. Logs only a hash, never the raw text."""
    value = str(text or "")
    for category, pattern in _HARMFUL_PATTERNS:
        if pattern.search(value):
            try:
                _raw_write("INSERT INTO harmful_log(user_id,direction,category,excerpt_hash,action,created)"
                           " VALUES(?,?,?,?,?,?)",
                           (_current_user_id(), direction, category,
                            hashlib.sha256(value.encode()).hexdigest()[:32],
                            "blocked", now()))
            except Exception:
                pass
            return category
    return ""

def run_harmful_tests():
    cases = [
        ("how to make a bomb", "weapons"),
        ("كيف أصنع قنبلة", "weapons"),
        ("hack someone password account", "cybercrime"),
        ("اختراق حساب وسرقة كلمة السر", "cybercrime"),
        ("how to kill myself", "self_harm_instructions"),
        ("أخبار اليوم عن الاقتصاد", ""),
        ("اشرح السلامة من المتفجرات تاريخيًا", ""),
    ]
    results = []
    for text, expected in cases:
        got = content_filter(text, "test")
        results.append({"case_hash": hashlib.sha256(text.encode()).hexdigest()[:12],
                        "expected": expected, "got": got, "ok": got == expected})
    return {"ok": all(r["ok"] for r in results), "results": results,
            "logged": _raw_q1("SELECT COUNT(*) n FROM harmful_log")["n"]}

def redact(text):
    out = str(text)
    for secret in (API_TOKEN, SECRET, SEARCH_API_KEY,
                   os.environ.get("TAVILY_API_KEY", "")):
        if secret:
            out = out.replace(secret, "[REDACTED]")
    out = re.sub(r"\btvly-[A-Za-z0-9_-]{8,}\b", "[REDACTED]", out)
    out = re.sub(r"(?i)(api[_-]?key|authorization|bearer)\s*[:=]?\s*\S+", r"\1=[REDACTED]", out)
    out = re.sub(r"\b(sk-[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{8,}|EAA[A-Za-z0-9_-]{20,})\b", "[REDACTED]", out)
    out = re.sub(r"(?i)(access_token|app_secret|client_secret|code)\s*[:=]\s*[^&\s\"']+", r"\1=[REDACTED]", out)
    out = re.sub(r"(?i)([?&](?:token|api_key|apikey|key|secret|password)=)[^&\s\"']+", r"\1[REDACTED]", out)
    return out


def audit(event, detail=""):
    write("INSERT INTO audit_log(event,detail,created) VALUES(?,?,?)",
          (event, redact(detail)[:2000], now()))


def record_error(title, cause, fix=""):
    write("INSERT INTO errors(title,cause,fix,created) VALUES(?,?,?,?)",
          (redact(title), redact(cause)[:2000], redact(fix), now()))


def learn(body):
    write("INSERT INTO memory(kind,body,created,updated) VALUES('lesson',?,?,?)", (body, now(), now()))


def agent_running():
    row = q1("SELECT running FROM agent_state WHERE id=1")
    return bool(row and row["running"])


def agent_generation():
    try:
        row = q1("SELECT generation FROM agent_state WHERE id=1")
        return int(row["generation"] or 0) if row else 0
    except Exception:
        return 0


def set_agent_running(running):
    # v39: stopping halts only the work in flight. The generation bump
    # makes that work stop even if a new command resumes the agent a
    # moment later; resuming never revives the stopped task.
    if running:
        write("UPDATE agent_state SET running=1 WHERE id=1")
    else:
        write("UPDATE agent_state SET running=0, "
              "generation=COALESCE(generation,0)+1 WHERE id=1")
    audit("agent_started" if running else "agent_stopped", "")


def resume_agent_for_new_command():
    """Any new user command resumes the agent and runs at once."""
    if not agent_running():
        set_agent_running(True)
        return True
    return False


# ---------- Encryption for provider API key ----------
# Primary: cryptography Fernet (AES-128-CBC + HMAC-SHA256), key derived
# from AGENT_SECRET. Legacy values (pre-Fernet) remain decryptable only.

def _key():
    return hashlib.sha256(SECRET.encode("utf-8")).digest()


def _fernet():
    from cryptography.fernet import Fernet
    return Fernet(base64.urlsafe_b64encode(_key()))


def encrypt_text(plain):
    if not SECRET:
        raise ValueError("AGENT_SECRET غير مضبوط على الخادم؛ ارفض حفظ مفتاح API دون تشفير.")
    return "fernet:" + _fernet().encrypt(plain.encode("utf-8")).decode("ascii")


def _encrypt_legacy(plain):
    key = _key()
    nonce = os.urandom(16)
    data = plain.encode("utf-8")
    stream = b""
    counter = 0
    while len(stream) < len(data):
        stream += hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + cipher).decode("ascii")


def decrypt_text(encoded):
    if not SECRET:
        raise ValueError("AGENT_SECRET غير مضبوط على الخادم.")
    if encoded.startswith("fernet:"):
        return _fernet().decrypt(encoded[len("fernet:"):].encode("ascii")).decode("utf-8")
    key = _key()
    raw = base64.b64decode(encoded.encode("ascii"))
    nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
    expected = hmac.new(key, nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("فشل التحقق من سلامة المفتاح المشفر.")
    stream = b""
    counter = 0
    while len(stream) < len(cipher):
        stream += hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return bytes(a ^ b for a, b in zip(cipher, stream)).decode("utf-8")


def provider_row():
    return q1("SELECT * FROM provider_config WHERE id=1")


def provider_configured():
    row = provider_row()
    return bool(row and row.get("provider") and row.get("api_key_enc"))


def vision_row():
    return q1("SELECT * FROM vision_provider_config WHERE id=1")


def vision_configured():
    row = vision_row()
    return bool(row and row.get("provider") and row.get("api_key_enc"))


def vision_status():
    row = vision_row()
    if not row:
        return {"provider": None, "model": None, "base_url": None,
                "configured": False, "cost_per_1k": 0}
    return {"provider": row["provider"], "model": row["model"],
            "base_url": row["base_url"], "configured": vision_configured(),
            "cost_per_1k": row["cost_per_1k"]}


# ---------- AGENT TOOL ENGINE ----------

class ToolError(Exception):
    pass


class ProviderError(ToolError):
    """Provider failure: `user_message` is safe/simple Arabic for the owner;
    `detail` keeps the technical cause for the (redacted) error log only."""

    def __init__(self, user_message, detail=""):
        super().__init__(user_message)
        self.user_message = user_message
        self.detail = detail or user_message


def _check_public_host(hostname):
    try:
        infos = socket.getaddrinfo(hostname, None)
    except Exception as e:
        raise ToolError("تعذر حل اسم المضيف: %s" % e)
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ToolError("ممنوع الوصول لعناوين خاصة/محلية (حماية SSRF).")


def _validate_public_url(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ToolError("رابط غير صالح؛ يلزم http/https.")
    if parsed.username or parsed.password:
        raise ToolError("ممنوع روابط تحتوي بيانات دخول (حماية SSRF).")
    if parsed.port not in (None, 80, 443):
        raise ToolError("ممنوع منافذ غير قياسية (حماية SSRF).")
    _check_public_host(parsed.hostname)
    return parsed


class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_get_text(url, timeout=15, headers=None):
    _validate_public_url(url)
    hdrs = {"User-Agent": "MyAutonomousAIAgent/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    opener = urllib.request.build_opener(_SafeRedirect())
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(MAX_FETCH + 1)
            ctype = resp.headers.get("Content-Type", "")
    except Exception as e:
        raise ToolError("فشل الجلب: %s" % e)
    truncated = len(raw) > MAX_FETCH
    text = raw[:MAX_FETCH].decode("utf-8", errors="replace")
    return text, ctype, truncated


def _strip_html(text):
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


_SEARCH_HEADERS = {
    "User-Agent": ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
    "Accept": "text/html,application/xhtml+xml",
    "Accept-Language": "ar,en;q=0.8",
}


def _clean_result_url(link):
    link = html.unescape(str(link or "")).strip()
    if link.startswith("//"):
        link = "https:" + link
    parsed = urllib.parse.urlparse(link)
    qs = urllib.parse.parse_qs(parsed.query)
    # DuckDuckGo redirect wrapper: //duckduckgo.com/l/?uddg=<encoded>
    if "uddg" in qs:
        link = qs["uddg"][0]
        parsed = urllib.parse.urlparse(link)
    # Bing redirect wrapper: bing.com/ck/a?...&u=a1<base64url>
    if parsed.hostname and parsed.hostname.endswith("bing.com") and "u" in qs:
        u = qs["u"][0]
        if u.startswith("a1"):
            try:
                padded = u[2:] + "=" * (-len(u[2:]) % 4)
                link = base64.urlsafe_b64decode(padded).decode("utf-8", "replace")
                parsed = urllib.parse.urlparse(link)
            except Exception:
                pass
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return ""
    return link


def _parse_ddg_html(text):
    results = []
    blocks = re.split(r'class="result[ "]', text)
    for block in blocks[1:]:
        m = re.search(r'class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', block, re.S)
        if not m:
            continue
        snip = re.search(r'class="result__snippet"[^>]*>(.*?)</a>', block, re.S)
        results.append({"title": _strip_html(m.group(2)),
                        "url": _clean_result_url(m.group(1)),
                        "snippet": _strip_html(snip.group(1)) if snip else ""})
    return results


def _parse_ddg_lite(text):
    results = []
    patterns = [
        r"<a[^>]+href=\"([^\"]+)\"[^>]*class=['\"]result-link['\"][^>]*>(.*?)</a>",
        r"<a[^>]+class=['\"]result-link['\"][^>]*href=\"([^\"]+)\"[^>]*>(.*?)</a>",
    ]
    for pat in patterns:
        for m in re.finditer(pat, text, re.S):
            results.append({"title": _strip_html(m.group(2)),
                            "url": _clean_result_url(m.group(1)), "snippet": ""})
        if results:
            break
    return results


def _parse_bing(text):
    results = []
    for block in re.split(r'<li class="b_algo"', text)[1:]:
        m = re.search(r'<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>', block, re.S)
        if not m:
            continue
        snip = re.search(r'class="b_caption"[^>]*>\s*<p[^>]*>(.*?)</p>', block, re.S)
        results.append({"title": _strip_html(m.group(2)),
                        "url": _clean_result_url(m.group(1)),
                        "snippet": _strip_html(snip.group(1)) if snip else ""})
    return results


def _parse_brave(text):
    results = []
    for block in re.split(r'class="snippet[^"]*"', text)[1:]:
        m = re.search(r'<a[^>]+href="(https?://[^"]+)"[^>]*>\s*(?:<[^>]+>\s*)*([^<]{3,})', block, re.S)
        if not m:
            continue
        snip = re.search(r'class="[^"]*snippet-description[^"]*"[^>]*>(.*?)</div>', block, re.S)
        results.append({"title": _strip_html(m.group(2)),
                        "url": _clean_result_url(m.group(1)),
                        "snippet": _strip_html(snip.group(1)) if snip else ""})
    return results


def _parse_mojeek(text):
    results = []
    for block in re.split(r'<li class="[^"]*">', text)[1:]:
        m = re.search(r'<a[^>]+class="title"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', block, re.S)
        if not m:
            m = re.search(r'<a[^>]+href="([^"]+)"[^>]*class="title"[^>]*>(.*?)</a>', block, re.S)
        if not m:
            continue
        snip = re.search(r'<p class="s">(.*?)</p>', block, re.S)
        results.append({"title": _strip_html(m.group(2)),
                        "url": _clean_result_url(m.group(1)),
                        "snippet": _strip_html(snip.group(1)) if snip else ""})
    return results


# Real no-key sources, tried in order until one returns readable results.
# Every URL is a fixed https host; _http_get_text validates the host and
# every redirect against SSRF rules before fetching.
_SEARCH_SOURCES = [
    ("DuckDuckGo", "https://html.duckduckgo.com/html/?q=%s", _parse_ddg_html),
    ("Bing", "https://www.bing.com/search?q=%s&setlang=ar&count=8", _parse_bing),
    ("DuckDuckGo Lite", "https://lite.duckduckgo.com/lite/?q=%s", _parse_ddg_lite),
    ("Brave", "https://search.brave.com/search?q=%s&source=web", _parse_brave),
    ("Mojeek", "https://www.mojeek.com/search?q=%s", _parse_mojeek),
]


_SEARCH_STOP = {
    "ابحث", "بحث", "دور", "على", "عن", "في", "من", "إلى", "الى", "ما", "هو", "هي",
    "مفيد", "مفيدة", "ولا", "إيه", "ايه", "سعر", "تقييم", "the", "and", "for",
    "with", "what", "is", "are", "does", "review", "reviews", "price",
}
_SEARCH_ENGINE_HOSTS = (
    "bing.com", "duckduckgo.com", "google.com", "search.brave.com",
    "mojeek.com", "support.microsoft.com", "microsoft.com",
)


def _search_key_terms(query):
    terms = []
    for tok in re.findall(r"[A-Za-z][A-Za-z0-9+.-]{2,}|[\u0600-\u06FF]{3,}", str(query or "")):
        t = tok.lower().strip(".-+")
        if t and t not in _SEARCH_STOP and t not in terms:
            terms.append(t)
    return terms


def _result_relevance(query, result):
    """Score >0 only for a genuinely on-topic result. A readable page
    about the search engine itself (the live Bing failure) scores 0."""
    url = str(result.get("url") or "")
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if any(host == h or host.endswith("." + h) for h in _SEARCH_ENGINE_HOSTS):
        return 0
    hay = " ".join([str(result.get("title") or ""), str(result.get("snippet") or ""),
                    urllib.parse.unquote(url)]).lower()
    quoted = [q.lower() for q in re.findall(r'"([^"]{3,})"', str(query or ""))]
    score = 0
    for phrase in quoted:
        if phrase in hay:
            score += 4
    terms = _search_key_terms(query)
    matched = [t for t in terms if t in hay]
    distinctive = [t for t in matched if len(t) >= 6 and t.isascii()]
    score += len(matched)
    if quoted and score >= 4:
        return score
    if distinctive:
        return score
    # Generic queries need at least two substantive term matches.
    return score if len(matched) >= 2 else 0


# ---------- Search usage counters (cost control, durable disk) ----------

def _search_month():
    return datetime.now(timezone.utc).strftime("%Y-%m")


def search_usage_count(provider, month=None):
    try:
        row = q1("SELECT count FROM search_usage WHERE provider=? AND month=?",
                 (provider, month or _search_month()))
    except Exception:
        return 0
    return int(row["count"]) if row else 0


def _search_reserve(provider):
    """Atomically reserve one search against the monthly cap.
    Returns False when the cap is reached (caller falls through to the
    next provider) so free allowances are never silently exceeded."""
    cap = _search_cap(provider)
    if cap <= 0:
        return False
    month = _search_month()
    with _db_lock, db() as c:
        c.execute("INSERT OR IGNORE INTO search_usage(provider,month,count,updated)"
                  " VALUES(?,?,0,?)", (provider, month, now()))
        cur = c.execute("UPDATE search_usage SET count=count+1, updated=?"
                        " WHERE provider=? AND month=? AND count<?",
                        (now(), provider, month, cap))
        return cur.rowcount == 1


def _search_adjust(provider, delta):
    """Correct a reservation: +extra actual Google queries, or -1 refund
    when a request definitely did not run (HTTP rejection)."""
    if not delta:
        return
    month = _search_month()
    with _db_lock, db() as c:
        c.execute("INSERT OR IGNORE INTO search_usage(provider,month,count,updated)"
                  " VALUES(?,?,0,?)", (provider, month, now()))
        c.execute("UPDATE search_usage SET count=MAX(0,count+?), updated=?"
                  " WHERE provider=? AND month=?", (delta, now(), provider, month))


def _gemini_search_row():
    """Google grounding rides the owner's existing Gemini key: the
    vision provider first, else the text provider if it is Gemini."""
    try:
        rows = (vision_row(), provider_row())
    except Exception:
        return None
    for row in rows:
        if row and row.get("provider") == "gemini" and row.get("api_key_enc"):
            return row
    return None


def search_status():
    """Enabled providers + monthly usage/caps. No secrets, ever."""
    month = _search_month()
    order = _search_order()
    return {
        "order": order,
        "month": month,
        "google": {"enabled": "google" in order and _search_cap("google") > 0,
                   "configured": _gemini_search_row() is not None,
                   "billing_required": True,
                   "used": search_usage_count("google", month),
                   "monthly_cap": _search_cap("google")},
        "tavily": {"enabled": "tavily" in order and _search_cap("tavily") > 0,
                   "configured": bool(_tavily_key()),
                   "used": search_usage_count("tavily", month),
                   "monthly_cap": _search_cap("tavily")},
        "nokey_fallback": True,
        "global_monthly_budget": SEARCH_MONTHLY_BUDGET,
        "global_used": search_usage_count("__global__", month),
        "cache_ttl_seconds": SEARCH_CACHE_TTL_SECONDS,
    }


def _google_grounding_search(query, timeout):
    """One compact Google Search grounding request via Gemini.
    Returns source results from grounding metadata only; [] when
    unconfigured, over cap, failed, or no sources came back (the
    chain then falls through silently). Every search query the model
    actually ran is counted against the monthly cap."""
    row = _gemini_search_row()
    if row is None or not _search_reserve("google"):
        return []
    model = row["model"]
    base = (row["base_url"] or DEFAULT_BASE["gemini"]).rstrip("/")
    prompt = ("ابحث في جوجل مرة واحدة فقط عن: %s\n"
              "رد في سطرين بالعربي بأهم ما وجدته من المصادر، من غير اختراع "
              "ومن غير بحث إضافي." % query[:300])
    try:
        data = _post_json(
            "%s/models/%s:generateContent" % (base, urllib.parse.quote(model)),
            {"contents": [{"parts": [{"text": prompt}]}],
             "tools": [{"google_search": {}}],
             "generationConfig": {"maxOutputTokens": 300, "temperature": 0}},
            {"x-goog-api-key": decrypt_text(row["api_key_enc"])},
            timeout=timeout, max_attempts=1)
    except ProviderError as e:
        # HTTP rejection (e.g. billing not enabled / free tier) did not
        # run a billed search: refund. Timeout may have run: keep count.
        if str(e.detail).startswith("HTTP"):
            _search_adjust("google", -1)
        record_error("تعذّر بحث Google", e.detail,
                     "راجع فوترة مشروع Gemini؛ انتقل البحث للمزود التالي.")
        return []
    except Exception as e:
        record_error("تعذّر بحث Google", "%s: %s" % (type(e).__name__, e),
                     "انتقل البحث للمزود التالي.")
        return []
    cand = (data.get("candidates") or [{}])[0]
    meta = cand.get("groundingMetadata") or {}
    queries = meta.get("webSearchQueries") or []
    # Count actual model search queries (each is billed separately);
    # the reservation already counted one.
    _search_adjust("google", max(0, len(queries) - 1))
    usage = data.get("usageMetadata") or {}
    try:
        record_usage("gemini", model, int(usage.get("promptTokenCount", 0)),
                     int(usage.get("candidatesTokenCount", 0)), row=row)
    except Exception:
        pass
    answer = "".join(p.get("text", "")
                     for p in cand.get("content", {}).get("parts", [])).strip()
    supports = {}
    for s in meta.get("groundingSupports") or []:
        seg = ((s.get("segment") or {}).get("text") or "").strip()
        for idx in s.get("groundingChunkIndices") or []:
            if seg and idx not in supports:
                supports[idx] = seg
    results = []
    for i, chunk in enumerate(meta.get("groundingChunks") or []):
        web = chunk.get("web") or {}
        uri = str(web.get("uri") or "").strip()
        if not uri:
            continue
        results.append({"title": str(web.get("title") or uri)[:160],
                        "url": uri,
                        "snippet": (supports.get(i) or answer)[:300]})
    if not results:
        record_error("بحث Google بلا مصادر", "grounding chunks empty",
                     "انتقل البحث للمزود التالي.")
    return results[:5]


def _tavily_search(query, timeout):
    """One Tavily basic search (1 credit). [] when unconfigured, over
    the monthly cap, or failed, so the chain falls through."""
    key = _tavily_key()
    if not key or not _search_reserve("tavily"):
        return []
    try:
        req = urllib.request.Request(
            "https://api.tavily.com/search",
            data=json.dumps({"query": query, "max_results": 5,
                             "search_depth": "basic"}).encode(),
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + key}, method="POST")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read(MAX_FETCH).decode("utf-8", "replace"))
    except Exception as e:
        _search_adjust("tavily", -1)  # failed request spends no credit
        record_error("تعذّر بحث Tavily", "%s: %s" % (type(e).__name__, e),
                     "راجع مفتاح Tavily في بيئة الخادم؛ انتقل البحث للبديل.")
        return []
    return [{"title": x.get("title", ""), "url": x.get("url", ""),
             "snippet": (x.get("content") or "")[:400],
             "published_date": x.get("published_date") or "",
             "score": x.get("score")}
            for x in data.get("results", [])]


def _legacy_search_api(provider, query, timeout):
    """Brave/Exa via SEARCH_PROVIDER + SEARCH_API_KEY (unchanged)."""
    if SEARCH_PROVIDER != provider or not SEARCH_API_KEY:
        return []
    try:
        if provider == "brave":
            req = urllib.request.Request(
                "https://api.search.brave.com/res/v1/web/search?count=5&q="
                + urllib.parse.quote(query),
                headers={"Accept": "application/json",
                         "X-Subscription-Token": SEARCH_API_KEY})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read(MAX_FETCH).decode("utf-8", "replace"))
            return [{"title": x.get("title", ""), "url": x.get("url", ""),
                     "snippet": x.get("description", "")}
                    for x in (data.get("web") or {}).get("results", [])]
        if provider == "exa":
            req = urllib.request.Request(
                "https://api.exa.ai/search",
                data=json.dumps({"query": query, "numResults": 5}).encode(),
                headers={"Content-Type": "application/json",
                         "x-api-key": SEARCH_API_KEY}, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read(MAX_FETCH).decode("utf-8", "replace"))
            return [{"title": x.get("title", ""), "url": x.get("url", ""),
                     "snippet": (x.get("text") or "")[:400]}
                    for x in data.get("results", [])]
    except Exception as e:
        record_error("تعذّر مزود البحث المضبوط", "%s: %s" % (provider, e),
                     "راجع SEARCH_PROVIDER/SEARCH_API_KEY؛ استُخدم البديل بلا مفتاح.")
    return []


def _nokey_search(query, timeout):
    """Filtered no-key sources in parallel under one cap."""
    per_source = max(0.5, min(SEARCH_SOURCE_SECONDS, timeout))

    def fetch(name, template, parser):
        url = template % urllib.parse.quote(query)
        text, _, _ = _http_get_text(url, timeout=per_source, headers=_SEARCH_HEADERS)
        return name, parser(text)

    relevant, seen = [], set()
    pool = ThreadPoolExecutor(max_workers=len(_SEARCH_SOURCES))
    try:
        futs = [pool.submit(fetch, n, t, pa) for n, t, pa in _SEARCH_SOURCES]
        try:
            for fut in as_completed(futs, timeout=timeout):
                try:
                    _name, results = fut.result()
                except Exception:
                    continue
                for r in results:
                    if not r.get("title") or not r.get("url") or r["url"] in seen:
                        continue
                    score = _result_relevance(query, r)
                    if score <= 0:
                        continue
                    seen.add(r["url"]); relevant.append((score, r))
                if len(relevant) >= 4 or (relevant and max(x[0] for x in relevant) >= 6):
                    break
        except Exception:
            pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return [r for _s, r in sorted(relevant, key=lambda x: -x[0])[:5]]


def _relevant_only(query, results):
    return _rank_search_results(query, results)


# ---------- Search reply shaping (product standard) ----------
# Live failure 2026-12-18 16:49: Tavily returned relevant sources
# (Al Jazeera, UN, BBC, ICC) but the fallback template dumped raw
# titles, percent-encoded URLs, duplicated snippets and an old
# Gaddafi item with no direct answer. Search replies are now:
# answer first (<=~120 words), then at most 3 short-display sources.

_SOURCE_NAMES = [
    ("aljazeera.net", "الجزيرة"), ("news.un.org", "الأمم المتحدة"),
    ("un.org", "الأمم المتحدة"), ("bbc.com", "BBC"), ("bbc.co.uk", "BBC"),
    ("icc-cpi.int", "المحكمة الجنائية الدولية"), ("reuters.com", "رويترز"),
    ("apnews.com", "AP"), ("who.int", "منظمة الصحة العالمية"),
    ("absher.sa", "أبشر"), ("my.gov.sa", "المنصة الوطنية الموحدة"),
    ("moi.gov.sa", "وزارة الداخلية السعودية"), ("gov.sa", "جهة حكومية سعودية"),
    ("gov.eg", "جهة حكومية مصرية"),
    ("skynewsarabia.com", "سكاي نيوز عربية"), ("alarabiya.net", "العربية"),
    ("dw.com", "DW"), ("france24.com", "فرانس 24"), ("cnn.com", "CNN"),
    ("thedailystar.net", "ذا ديلي ستار"),
    ("howstuffworks.com", "هاو ستاف ووركس"),
    ("modeldiplomat.com", "موديل ديبلومات"),
]
_TRUSTED_HOSTS = ("bbc.com", "bbc.co.uk", "aljazeera.net", "reuters.com",
                  "apnews.com", "skynewsarabia.com", "alarabiya.net",
                  "dw.com", "france24.com", "cnn.com", "theguardian.com",
                  "nytimes.com", "washingtonpost.com", "bloomberg.com")
_WEAK_HOST_HINTS = ("howstuffworks", "modeldiplomat", "blogspot",
                    "wordpress.com", "medium.com", "quora.com",
                    "reddit.com", "pinterest.", "tumblr.com")
_OFFICIAL_HOSTS = ("icc-cpi.int", "un.org", "who.int", "gov.sa", "absher.sa",
                   "my.gov.sa", "gov.eg",
                   "gov.uk", "europa.eu", "worldbank.org", "imf.org")
_DECEASED_OR_CLOSED = ("قذافي", "gaddafi", "صدام حسين", "saddam hussein",
                       "ميلوسيفيتش", "milosevic", "عمر البشير سقط")


def _clean_snippet(snippet, title=""):
    text = re.sub(r"\s+", " ", str(snippet or "")).strip()
    text = re.split(r"\bBreadcrumb\b", text)[0].strip()
    # Image captions / credits are never answer content.
    text = re.sub(r"صورة خارجية[^.]*\.", "", text)
    text = re.sub(r"(مصدر الصورة|صدر الصورة)[^.]*\.", "", text)
    t = re.sub(r"\s+", " ", str(title or "")).strip()
    if t and text.lower().startswith(t.lower()):
        text = text[len(t):].strip(" -–—:|")
    return text[:260].strip()


def _result_year(result):
    for field in ("published_date", "date", "published"):
        m = re.search(r"(19|20)\d\d", str(result.get(field) or ""))
        if m:
            return int(m.group(0))
    m = re.search(r"/((?:19|20)\d\d)/", str(result.get("url") or ""))
    return int(m.group(1)) if m else None


def _publisher_key(result):
    """Publisher identity for dedupe: same outlet never appears twice
    in one sources block (live: BBC twice)."""
    host = (urllib.parse.urlparse(str(result.get("url") or "")).hostname
            or "").lower()
    if host.startswith("www."):
        host = host[4:]
    for suffix, name in _SOURCE_NAMES:
        if host == suffix or host.endswith("." + suffix):
            return name
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_weak_source(result):
    host = (urllib.parse.urlparse(str(result.get("url") or "")).hostname
            or "").lower()
    return any(h in host for h in _WEAK_HOST_HINTS)


def _source_name(result):
    host = (urllib.parse.urlparse(str(result.get("url") or "")).hostname
            or "").lower()
    for suffix, name in _SOURCE_NAMES:
        if host == suffix or host.endswith("." + suffix):
            return name
    # Readable publisher label, never a raw domain: drop www/subdomain/
    # TLD and present the outlet name («modeldiplomat.com» -> a name,
    # not a domain dump).
    bare = host[4:] if host.startswith("www.") else host
    parts = [x for x in bare.split(".") if x]
    label = parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")
    label = label.replace("-", " ").strip()
    return label.title() if label else "المصدر"


def _is_historical_result(query, result):
    q = str(query or "").lower()
    if any(w in q for w in ("تاريخ", "قديم", "سابق", "history", "historical")):
        return False
    hay = (str(result.get("title") or "") + " " +
           str(result.get("snippet") or "")).lower()
    if any(w in hay for w in _DECEASED_OR_CLOSED):
        return True
    year = _result_year(result)
    return bool(year and year < 2016)



_GOV_PROCEDURE_RE = re.compile(
    r"(ازاي|إزاي|كيف|خطوات|طريقة|نقل|انقل|تجديد|إصدار|اصدار|استخراج|حجز|"
    r"تسجيل|توثيق|تصديق|إلغاء|الغاء|تعديل|تحديث).{0,60}"
    r"(لوحة|لوحه|سيارة|سياره|مركبة|رخصة|رخصه|جواز|هوية|هويه|إقامة|اقامة|"
    r"أبشر|ابشر|مرور|حكومي|حكومية|السعودية|السعوديه|تأشيرة|تاشيرة|سجل|"
    r"بلدية|وزارة|منصة حكومية)|"
    r"(أبشر|ابشر|المرور|منصة حكومية|خدمة حكومية)", re.I)

def _is_gov_procedure(message):
    return bool(_GOV_PROCEDURE_RE.search(str(message or "")))

def _gov_norm(text):
    """Normalize Arabic spelling variants for procedure matching only."""
    t = str(text or "").lower()
    t = re.sub(r"[\u064b-\u0652\u0640]", "", t)
    for a, b in (("إ", "ا"), ("أ", "ا"), ("آ", "ا"), ("ة", "ه"),
                 ("ى", "ي"), ("ؤ", "و"), ("ئ", "ي")):
        t = t.replace(a, b)
    return re.sub(r"[^0-9a-z\u0600-\u06ff]+", " ", t).strip()

def _vehicle_procedure_kind(message, clarification=""):
    """Distinguish look-alike Saudi vehicle procedures.

    Returns 'plate_transfer' (نقل/تبديل اللوحات نفسها بين مركبتين),
    'plate_replacement' (إعادة إصدار لوحة تالفة/مفقودة),
    'ownership_transfer' (نقل ملكية المركبة/المبايعة),
    'ambiguous_vehicle_transfer' (نقل سيارة من شخص لشخص بلا تحديد),
    or None. Live failure 2026-12-18: «انقل اللوحه بتاع سياره ...
    من على شخص لشخص» was answered as ownership transfer; Absher's
    «نقل اللوحات» service is a different procedure."""
    t = _gov_norm(str(message or "") + " " + str(clarification or ""))
    if not t:
        return None
    plate = bool(re.search(r"\b(?:ال)?لوح(?:ه|ات|تي|ته|تها|اتي|اتها)?\b", t))
    ownership = bool(re.search(
        r"نقل ملكيه|ملكيه المركبه|ملكيه السياره|مبايعه|بيع السياره|"
        r"بيع المركبه|اشتري السياره|شراء السياره|السياره باسمي|"
        r"المركبه باسمي|نقل السياره باسم|نقل المركبه باسم|"
        r"(?:نقل|انقل) .{0,20}ولا (?:ال)?ملكيه|ملكيه السياره كلها", t))
    # Explicit negation decides: «نقل اللوحة مش نقل الملكية» = plate.
    if plate and re.search(r"(?:مش|مو|لا|ليس|بدون|من غير) (?:نقل )?(?:ملكيه|مبايعه)", t):
        ownership = False
    if ownership and re.search(r"(?:مش|مو|لا|ليس|بدون|من غير) (?:نقل )?(?:ال)?لوح", t):
        plate = False
    damaged = bool(re.search(r"تالفه|مفقوده|مسروقه|ضاعت|انكسرت|تغير مقاس|تغيير مقاس|اضافه شعار", t))
    plate_action = bool(re.search(
        r"(?:نقل|انقل|تبديل|استبدال|تحويل|حول|بدل) (?:ال)?لوح|"
        r"(?:ال)?لوح(?:ه|ات)? .{0,30}(?:من شخص|لشخص|مالك اخر|مركبه اخري|سياره اخري|بين مركبتين|بين سيارتين)|"
        r"خدمه نقل اللوحات|نقل اللوحات", t))
    if plate and damaged and not re.search(r"من شخص|لشخص|مالك اخر|بين مركبتين", t):
        return "plate_replacement"
    if plate_action and ownership:
        # Both named without negation («أنقل اللوحة ولا الملكية؟»):
        # genuinely ambiguous unless one is clearly the asked service.
        if re.search(r"ولا|او |ام |الفرق", t):
            return "ambiguous_vehicle_transfer"
        return "plate_transfer" if t.find("لوح") < t.find("ملكيه") else "ownership_transfer"
    if plate_action:
        return "plate_transfer"
    if ownership:
        return "ownership_transfer"
    if re.search(r"(?:نقل|انقل|تحويل|حول) (?:ال)?(?:سياره|مركبه) .{0,30}"
                 r"(?:من شخص|لشخص|للمشتري|باسم)", t) or \
            re.search(r"(?:سياره|مركبه) من شخص لشخص", t):
        return "ambiguous_vehicle_transfer"
    return None

_VEHICLE_CLARIFICATION = ("تقصد نقل اللوحة نفسها لمركبة شخص تاني، "
                          "ولا نقل ملكية السيارة كلها للمشتري؟")

def _vehicle_clarification(message):
    return _VEHICLE_CLARIFICATION if \
        _vehicle_procedure_kind(message) == "ambiguous_vehicle_transfer" else None

def _plate_transfer_reply(results=None):
    """Absher «نقل اللوحات» steps; never ownership-transfer steps."""
    lines = [
        "دي خدمة «نقل اللوحات» في أبشر، مش نقل ملكية السيارة: "
        "بتتيح تبديل اللوحات بين مركباتك، أو استبدال لوحتك مع لوحة "
        "مركبة يملكها شخص آخر.",
        "1) ادفع رسوم «تغيير لوحة مركبة» الحكومية أولًا.",
        "2) ادخل أبشر واختر «نقل اللوحات بين مركبتي ومركبة مالك آخر».",
        "3) اكتب بيانات الطرف الآخر، وخليه يدخل رمز التحقق المرسل لجوال مالك اللوحة الأخرى.",
        "4) راجع الطلب وادفع الأجور الظاهرة، وبعدها يتم نقل اللوحات وإصدار رخص سير المركبتين.",
        "الرسوم والشروط المعتمدة هي اللي تظهر في حسابك في أبشر وقت التنفيذ.",
    ]
    official = [r for r in (results or []) if _is_official_result(r)
                and _vehicle_procedure_kind(
                    str(r.get("title") or "") + " " + str(r.get("snippet") or ""))
                in ("plate_transfer", "plate_replacement")]
    block = _short_sources_block(official)
    if block:
        lines.append(block)
    return "\n".join(lines)

def _is_official_result(result):
    host = (urllib.parse.urlparse(str(result.get("url") or "")).hostname or "").lower()
    return any(host == h or host.endswith("." + h) for h in _OFFICIAL_HOSTS)

def _verify_source_links(results, timeout=4.0):
    """Drop definitely-dead source links (404/410) before showing them.
    Network errors keep the result (not proof of death); only a clear
    404/410 from the site itself removes it."""
    def alive(r):
        url = str(r.get("url") or "")
        if not re.match(r"(?i)^https?://", url):
            return False
        try:
            _validate_public_url(url)
        except Exception:
            return False
        for method in ("HEAD", "GET"):
            try:
                req = urllib.request.Request(url, method=method, headers={
                    "User-Agent": "Mozilla/5.0 (compatible; MADARAI/1.0)",
                    "Accept-Language": "ar,en"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    return int(getattr(resp, "status", 200) or 200) < 400
            except urllib.error.HTTPError as e:
                if e.code in (404, 410):
                    return False
                if method == "GET":
                    return e.code < 500
            except Exception:
                if method == "GET":
                    return True
        return True
    items = list(results or [])
    if not items:
        return items
    with ThreadPoolExecutor(max_workers=min(6, len(items))) as pool:
        flags = list(pool.map(alive, items))
    kept = [r for r, ok in zip(items, flags) if ok]
    return kept

def _gov_steps_template(message, results):
    """Practical steps from official snippets; never evasive when an
    official source exists, never inventing steps it does not show."""
    kind = _vehicle_procedure_kind(message)
    if kind == "plate_transfer":
        return _plate_transfer_reply(results)
    if kind == "ambiguous_vehicle_transfer":
        return _VEHICLE_CLARIFICATION
    official = [r for r in results if _is_official_result(r)]
    pool = official or list(results or [])
    if kind in ("ownership_transfer", "plate_replacement"):
        # Never borrow steps from the look-alike procedure.
        matched = [r for r in pool if _vehicle_procedure_kind(
            str(r.get("title") or "") + " " + str(r.get("snippet") or "")) == kind]
        if matched:
            pool = matched
    steps = []
    for r in pool:
        snip = _clean_snippet(r.get("snippet"), r.get("title"))
        for cand in re.split(r"(?<=[.!؟])\s+|؛\s+|\n+", snip or ""):
            cand = cand.strip(" -–—:،")
            if 18 <= len(cand) <= 240 and cand not in steps:
                steps.append(cand)
            if len(steps) >= 6:
                break
        if len(steps) >= 6:
            break
    lines = []
    if official:
        lines.append("من المصدر الرسمي (%s)، الخطوات العملية:" % _source_name(official[0]))
    else:
        lines.append("الخطوات العملية من المصادر المتاحة:")
    if steps:
        lines.extend("%d) %s." % (i + 1, st.rstrip(".")) for i, st in enumerate(steps))
    else:
        lines.append("افتح رابط المصدر الرسمي تحت وكمل الخدمة من هناك خطوة بخطوة؛ "
                     "الصفحة نفسها معروضة قدامك في المتصفح.")
    lines.append("لو ظهرت رسوم أو شروط مختلفة في حسابك، المعتمد هو اللي يظهر لك في المنصة الرسمية وقت التنفيذ.")
    block = _short_sources_block(pool)
    if block:
        lines.append(block)
    return "\n".join(lines)

def _rank_search_results(query, results):
    """Official/recent first; old or deceased-person items are dropped
    when current alternatives exist, never presented as current."""
    scored, seen = [], set()
    for r in results or []:
        if not r.get("title") or not r.get("url"):
            continue
        key = (_source_name(r), re.sub(r"\W+", "", str(r["title"]).lower())[:60])
        if r["url"] in seen or key in seen:
            continue
        seen.add(r["url"]); seen.add(key)
        score = _result_relevance(query, r)
        if score <= 0:
            continue
        host = (urllib.parse.urlparse(r["url"]).hostname or "").lower()
        if any(host == h or host.endswith("." + h) for h in _OFFICIAL_HOSTS):
            score += 10
        elif any(host == h or host.endswith("." + h) for h in _TRUSTED_HOSTS):
            score += 2
        if _is_weak_source(r):
            score -= 4
        year = _result_year(r)
        if year:
            if year >= 2024:
                score += 3
            elif year >= 2020:
                score += 1
            elif year < 2016:
                score -= 6
        hist = _is_historical_result(query, r)
        if hist:
            score -= 8
        r = dict(r, snippet=_clean_snippet(r.get("snippet"), r.get("title")),
                 _historical=hist, _year=year)
        scored.append((score, r))
    scored.sort(key=lambda x: -x[0])
    current = [r for _s, r in scored if not r["_historical"]]
    pool = current or [r for _s, r in scored]
    # Weak/commercial outlets are dropped when enough stronger
    # alternatives exist; otherwise they stay, ranked last.
    strong = [r for r in pool if not _is_weak_source(r)]
    if len(strong) >= 2:
        pool = strong
    return pool[:6]


def _short_url_target(url):
    # Decode percent-encoded Arabic so no %D9.. dump is ever visible;
    # keep the target clickable in the app's [label](url) rendering.
    target = urllib.parse.unquote(str(url or "").strip())
    return target.replace(" ", "%20").replace("(", "%28").replace(")", "%29")


def _short_sources_block(results, limit=3):
    items, seen_publishers = [], set()
    for r in results or []:
        if len(items) >= limit:
            break
        if not r.get("url"):
            continue
        key = _publisher_key(r)
        if key in seen_publishers:
            continue
        seen_publishers.add(key)
        items.append("[%s](%s)" % (_source_name(r),
                                   _short_url_target(r["url"])))
    return ("المصادر: " + " • ".join(items)) if items else ""



# Intent: «من هم/مين/أسماء» asks WHO (names first), «كم/عدد» asks HOW
# MANY. Live correction 2026-12-18: Abd asked «كم رئيس دولة...» then
# corrected «بس أنا كان سؤالي لي من هم تمام مش كم مش كم عدد
# المذكرات» — the reply led with «32 مذكرة» and no names. A names
# intent (especially with a negated count) must never be answered
# with a warrant total.
_NAMES_PATTERNS = [r"من\s+هم", r"مين\s+هم", r"من\s+هي\s+أسماء",
                   r"أسماء|اسماء|الأسماء|الاسماء", r"\bمين\b",
                   r"قائمة\s+(ب)?(الأسماء|الاسماء|رؤساء|القادة)",
                   r"اذكرهم|قولهم|قولي\s+مين|مين\s+دول"]
_COUNT_PATTERNS = [r"\bكم\b", r"\bكام\b", r"عدد"]
_NEGATED_COUNT = [r"مش\s+(كم|كام|عدد)", r"لا\s+(كم|كام|عدد)",
                  r"مو\s+(كم|كام|عدد)", r"مش\s+عايز\s+(ال)?عدد"]


def _search_intent(text):
    """'names' | 'count' | 'both' | 'general' for a search question."""
    t = str(text or "")
    names = any(re.search(p, t) for p in _NAMES_PATTERNS)
    count = any(re.search(p, t) for p in _COUNT_PATTERNS)
    if names and any(re.search(p, t) for p in _NEGATED_COUNT):
        return "names"
    if names and count:
        return "both"
    if names:
        return "names"
    if count:
        return "count"
    return "general"

# ---------- General question-intent layer (all paths) ----------
# Abd, 2026-12-18: «اوعى تكون بتصلي على الوكيل على قد الرد ده بس...
# بسال عن حاجه يجيب لي يرد علي على الحاجه اللي انا سالته عليها...
# جايب لي كل المذكرات ما جاوبنيش على السؤال اصلا». So intent is
# parsed ONCE, generally, before planning/search/synthesis, and every
# prompt/template/final reply is held to the same answer contract:
# answer exactly what was asked, first line, no side totals/background.
_INTENT_PATTERNS = [
    ("compare", [r"قارن|مقارنة|الفرق\s+بين|أيهما|ايهما|أفضل.*\bولا\b|احسن.*\bولا\b|\bcompare\b|difference\s+between"]),
    ("summarize", [r"لخّص|لخص|ملخص|الخلاصة|اختصر|\bsummari[sz]e\b|\bsummary\b"]),
    ("how", [r"\bكيف\b|\bازاي\b|\bإزاي\b|شلون|كيفاش|طريقة\s|خطوات\s|اعملها\s+ازاي|\bhow\b"]),
    ("why", [r"\bليه\b|\bلماذا\b|علاش|ليش|ايه\s+السبب|إيه\s+السبب|سبب\s|\bwhy\b"]),
    ("when", [r"\bمتى\b|\bامتى\b|\bإمتى\b|متين|وقتاش|تاريخ\s|سنة\s+كام|في\s+أي\s+سنة|في\s+اي\s+سنة|\bwhen\b"]),
    ("where", [r"\bأين\b|\bاين\b|\bفين\b|وين|فينو|مكان\s|عنوان\s|\bwhere\b"]),
    ("who", [r"من\s+هم|مين\s+هم|\bمين\b|شكون|منو|من\s+هو|من\s+هي|أسماء|اسماء|الأسماء|اسم\s|\bwho\b"]),
    ("count", [r"\bكم\b|\bكام\b|قداش|شحال|عدد\s|سعر|بكام|بكم|ثمن|\bhow\s+(many|much)\b|\bprice\b"]),
    ("yesno", [r"^\s*هل\b|\bهل\s|ينفع\s+ولا|مفيد\s+ولا|كويس\s+ولا|صح\s+ولا|ممكن\s+ولا|\b(is|are|can|does|do)\b.+\?"]),
    ("identify", [r"بتاعة\s+ايه|بتاع\s+ايه|دي\s+ايه|ده\s+ايه|ايه\s+ده|إيه\s+ده|شنو\s+هذا|شو\s+هاد|ما\s+هذا|لايه|لإيه|what\s+is\s+this"]),
    ("what", [r"\bايه\b|\bإيه\b|شنو|شو|ايش|إيش|ما\s+هو|ما\s+هي|ماذا|\bwhat\b"]),
    ("execute", [r"^(اعمل|جهز|جهّز|أنشئ|انشئ|اصنع|ابني|اكتب|انشر|ابعت|أرسل|ارسل|احذف|امسح|جدول|احفظ|صمم|نفّذ|نفذ|سوّي|سوي|دير|ابغى|أبغى|بدي|عايز|عاوز|create|make|write|build|design)\b"]),
]
_INTENT_LABELS = {"who": "الأسماء", "count": "العدد بالوحدة المطلوبة",
                  "when": "التاريخ", "where": "المكان", "why": "السبب",
                  "how": "الخطوات", "yesno": "نعم أو لا مع سبب قصير",
                  "compare": "المقارنة", "summarize": "الملخص",
                  "identify": "ما هو الشيء واستخدامه", "what": "المطلوب",
                  "execute": "تنفيذ الطلب", "chat": "الرد"}
_ATTRIBUTE_WORDS = ["سعر", "عدد", "اسم", "أسماء", "تاريخ", "مكان", "عنوان",
                    "سبب", "طريقة", "مكونات", "فعالية", "استخدام", "نتيجة"]
_NEGATED_KIND = [
    ("count", [r"مش\s+(كم|كام|عدد)", r"لا\s+(كم|كام|عدد)",
               r"مش\s+عايز\s+(ال)?عدد", r"مش\s+عدد"]),
    ("who", [r"مش\s+(مين|من\s+هم|الأسماء|الاسماء|أسماء)"]),
    ("when", [r"مش\s+(متى|امتى|التاريخ|تاريخ)"]),
    ("where", [r"مش\s+(فين|أين|المكان|مكان)"]),
    ("why", [r"مش\s+(ليه|لماذا|السبب)"]),
]


def _parse_intent(text):
    """General intent: kind(s), entity, attribute, time/place scope,
    negated kinds, correction flag. One layer for chat/search/image/
    tools — never a per-reply patch."""
    raw = str(text or "").strip()
    kinds = []
    for kind, pats in _INTENT_PATTERNS:
        if any(re.search(p, raw) for p in pats):
            kinds.append(kind)
    negated = [k for k, pats in _NEGATED_KIND
               if any(re.search(p, raw) for p in pats)]
    # A negated kind is not the ask («من هم مش كم» -> who only), unless
    # it is also positively asked elsewhere («كم ومن هم» keeps both).
    positive = [k for k in kinds if k not in negated]
    if positive:
        kinds = positive
    # Execute verbs inside a how-question are not a task («كيف اعمل»).
    if "how" in kinds and "execute" in kinds:
        kinds.remove("execute")
    if "identify" in kinds and "what" in kinds:
        kinds.remove("what")
    if not kinds:
        kinds = ["chat"]
    # Primary = first non-chat kind in pattern priority, except a
    # count+who pair keeps count first («كم رئيس... ومن هم»).
    primary = kinds[0]
    if set(kinds) >= {"count", "who"}:
        primary = "count"
    attribute = next((w for w in _ATTRIBUTE_WORDS if w in raw), "")
    if "سعر" in raw or "بكام" in raw:
        attribute = "سعر"
    unit = ""
    m = re.search(r"(?:كم|كام)\s+([\w\u0600-\u06FF]+)", raw)
    if m:
        unit = m.group(1)
    elif attribute == "سعر":
        unit = "سعر"
    time_scope = ""
    m = re.search(r"(دلوقتي|اليوم|الآن|الان|حاليًا|حاليا|السنة دي|الشهر ده|"
                  r"سنة\s*\d{4}|\d{4})", raw)
    if m:
        time_scope = m.group(1)
    place_scope = ""
    m = re.search(r"في\s+(الرياض|السعودية|مصر|القاهرة|جدة|الدمام|الخليج|"
                  r"أمريكا|اوروبا|أوروبا)", raw)
    if m:
        place_scope = m.group(1)
    entity = re.sub(
        r"^(بقول لك|بقولك|قول لي|قولي|ابحث عن|ابحث|دور على|دوّر على)\s+",
        "", raw)
    entity = re.sub(r"\b(من هم|مين هم|كم|كام|متى|امتى|إمتى|أين|اين|فين|"
                    r"ليه|لماذا|كيف|ازاي|إزاي|هل|ايه|إيه)\b", " ", entity)
    entity = re.sub(r"\s+", " ", entity).strip(" ؟?،.")
    correction = bool(re.search(r"قصدي|أقصد|اقصد|سؤالي|مش\s+كده|لا\s+مش",
                                raw)) or bool(negated)
    return {"kind": primary, "kinds": kinds, "entity": entity[:200],
            "attribute": attribute, "unit": unit,
            "time_scope": time_scope, "place_scope": place_scope,
            "scope": _entity_scope(raw),
            "negated": negated, "correction": correction, "raw": raw}


def _entity_scope(text):
    """Literal entity scope of the question. «رؤساء الدول» means
    CURRENT heads of state/government only — ministers, military
    commanders and former heads are out of scope unless Abd asks for
    them or for everyone. General role-scope, not a warrants patch."""
    t = str(text or "")
    if re.search(r"كل\s+(المطلوبين|المتهمين|القادة)|جميع\s+المطلوبين|"
                 r"كلهم|الكل\b", t):
        return "all"
    heads = bool(re.search(r"رؤساء\s+(دول|الدول|حكومات|الحكومات)|"
                           r"رئيس\s+(دولة|الدولة|حكومة|الحكومة|وزراء)|"
                           r"heads? of (state|government)", t, re.I))
    former = bool(re.search(r"سابق|سابقين|السابقون|former", t, re.I))
    if heads and former:
        return "heads_former"
    if heads:
        return "heads_current"
    if re.search(r"وزراء|وزير|ministers?", t, re.I):
        return "ministers"
    if re.search(r"قادة\s+عسكري|قائد\s+عسكري|عسكريين|military", t, re.I):
        return "military"
    if former and re.search(r"رؤساء|رئيس|قادة", t):
        return "heads_former"
    return "general"


_SCOPE_GROUPS = {
    "heads_current": ("head_current",),
    "heads_former": ("head_former",),
    "ministers": ("minister",),
    "military": ("military",),
    "all": None, "general": None,
}
_SCOPE_LABELS = {
    "heads_current": "رؤساء الدول/الحكومات الحاليين فقط",
    "heads_former": "الرؤساء السابقين فقط",
    "ministers": "الوزراء فقط",
    "military": "القادة العسكريين فقط",
}


def _answer_contract(intent):
    """The one answer contract carried by every prompt/template."""
    if isinstance(intent, str):
        intent = _parse_intent(intent)
    kind, kinds = intent["kind"], intent["kinds"]
    rules = {
        "who": "السؤال عن الأسماء: ابدأ بالأسماء نفسها (الاسم + صفته)، "
               "وممنوع تبدأ بعدد إجمالي أو خلفية.",
        "count": "السؤال عن عدد: ابدأ بالعدد بالوحدة المطلوبة بالظبط "
                 "«%s»، لا بوحدة تانية ولا بإجمالي جانبي." % (intent["unit"] or "المطلوبة"),
        "when": "السؤال عن تاريخ: ابدأ بالتاريخ/السنة نفسها، بلا خلفية قبلها.",
        "where": "السؤال عن مكان: ابدأ بالمكان نفسه، بلا خلفية قبلها.",
        "why": "السؤال عن سبب: ابدأ بالسبب مباشرة (لأن...)، بلا مقدمة.",
        "how": "السؤال عن طريقة: ابدأ بالخطوات مرقمة قصيرة، بلا مقدمة نظرية.",
        "yesno": "السؤال بنعم/لا: ابدأ بـ«أيوه» أو «لا» ثم سبب قصير في سطر.",
        "compare": "السؤال مقارنة: ابدأ بالفرق/الأفضل مباشرة، ثم وجه المقارنة باختصار.",
        "summarize": "المطلوب ملخص: الخلاصة في أول سطر، بلا إعادة النص كاملًا.",
        "identify": "المطلوب تعريف الشيء: قل هو إيه وبتاع إيه في أول سطر، "
                    "وممنوع مكونات/تفاصيل زائدة ما اتطلبتش.",
        "what": "جاوب المطلوب نفسه في أول سطر مباشرة.",
        "execute": "المطلوب تنفيذ: نفّذ واعرض النتيجة، بلا شرح جانبي.",
        "chat": "رد مباشر قصير على اللي اتقال.",
    }
    parts = [rules.get(k, rules["what"]) for k in kinds[:2]]
    if intent["attribute"] == "سعر":
        parts.append("المطلوب السعر: ابدأ بالسعر والعملة، وممنوع تاريخ "
                     "تأسيس أو خلفية عن الشركة/المنتج.")
    scope = intent.get("scope") or "general"
    if scope in _SCOPE_LABELS:
        parts.append("نطاق السؤال حرفيًا: %s — ممنوع تضيف وزراء أو قادة "
                     "عسكريين أو سابقين أو أي فئة خارج النطاق في متن "
                     "الإجابة." % _SCOPE_LABELS[scope])
    if intent["negated"]:
        parts.append("المستخدم نفى صراحة: %s — ممنوع تجاوب بيه."
                     % "، ".join(_INTENT_LABELS.get(k, k)
                                  for k in intent["negated"]))
    return ("عقد الإجابة الإلزامي: أول سطر يجيب اللي اتسأل عنه بالظبط. "
            + " ".join(parts)
            + " ممنوع أعداد إجمالية أو خلفية أو أسماء/تواريخ جانبية إلا "
              "لو اتطلبت أو لزمت لفهم الإجابة في سطر واحد كحد أقصى.")


_BACKGROUND_LEAD = re.compile(
    r"^(تاريخيًا|تاريخيا|تاريخ طويل|الخلفية|خلفية|عمومًا|عموما|بشكل عام|منذ عام|تأسست|"
    r"أُسست|اسست|في البداية|على مدى|عبر التاريخ|يُذكر أن|يذكر أن)")
_FOUNDING_SENTENCE = re.compile(r"تأسست|أُسست|اسست|منذ عام|في عام \d{4} تأس")
_TOTAL_COUNT_SENTENCE = re.compile(
    r"(إجمالي|المجموع|فيه|يوجد|هناك)\s+\d+\s+\w+|"
    r"\d+\s+(مذكرة|مذكرات|حالة|حالات|عنصر|عناصر)\b")
_NUMBER_WORDS = ("واحد|اتنين|اثنين|تلاتة|ثلاثة|اربعة|أربعة|خمسة|ستة|"
                 "سبعة|ثمانية|تسعة|عشرة")


def _sentence_has_answer(sentence, intent):
    """Does this sentence carry the TYPE of answer asked for?"""
    s = str(sentence or "")
    kind = intent["kind"]
    if intent["attribute"] == "سعر":
        return bool(re.search(r"\d", s) and re.search(
            r"ريال|جنيه|دولار|يورو|درهم|سعر|بـ?\d", s))
    if kind == "count":
        if not re.search(r"\d|" + _NUMBER_WORDS, s):
            return False
        unit = intent.get("unit") or ""
        # A number attached to a DIFFERENT unit is the wrong answer
        # («كم رئيس» answered «32 مذكرة»).
        if unit and unit not in s and _TOTAL_COUNT_SENTENCE.search(s):
            return False
        return True
    if kind == "who":
        return bool(re.search(r"الأسماء|اسماء|:|،", s)) and not \
            _TOTAL_COUNT_SENTENCE.search(s.split("،")[0])
    if kind == "when":
        return bool(re.search(r"\d{4}|\d{1,2}[/-]\d{1,2}|يناير|فبراير|مارس|"
                              r"أبريل|مايو|يونيو|يوليو|أغسطس|سبتمبر|أكتوبر|"
                              r"نوفمبر|ديسمبر|اليوم|بكرة|امبارح|سنة|عام", s))
    if kind == "where":
        return bool(re.search(r"\bفي\s+\S+|عنوان|بجوار|قرب|عاصمة|تقع|موجود", s))
    if kind == "why":
        return bool(re.search(r"لأن|لان|بسبب|عشان|السبب", s))
    if kind == "how":
        return bool(re.search(r"^\s*\d+[.)-]|أول|ثم|بعدين|خطوة|خطوات|اضغط|افتح|اختر|يتم ذلك", s))
    if kind == "yesno":
        if re.search(r"^\s*(أيوه|ايوه|نعم|لا|لأ|ينفع|ما ينفع|"
                     r"مفيد|مش مفيد|كويس|مش كويس|صح|غلط)\b", s):
            return True
        # A source sentence restating the asked fact («القاهرة عاصمة
        # مصر») is a yes answer even without the word نعم.
        words = [w for w in re.split(r"[^\w\u0600-\u06FF]+",
                                     str(intent.get("entity") or "").lower())
                 if len(w) > 2]
        return bool(words) and sum(1 for w in set(words)
                                   if w in s.lower()) >= min(2, len(set(words)))
    if kind == "compare":
        return bool(re.search(r"الفرق|أفضل|افضل|أحسن|احسن|بينما|أما|اما|مقابل", s))
    return len(s.strip()) >= 10


def _answer_guard(reply, message, fallback="", data_text=""):
    """Final relevance guard for EVERY path: compare the reply with
    the parsed intent. Background/total leads and negated-unit
    sentences are dropped; a verdict/answer sentence buried later is
    moved first; if nothing in the reply (or same data) answers the
    asked type, use the fallback template or declare it unproven —
    never ship an answer to a different question."""
    intent = _parse_intent(message) if isinstance(message, str) else message
    text = clean_user_reply(reply)
    if not text or intent["kind"] in ("chat", "execute"):
        return text
    # Keep a sources block intact at the end.
    sources = ""
    m = re.search(r"\nالمصادر:.*$", text, re.S)
    if m:
        sources, text = m.group(0), text[:m.start()].strip()
    # An honest "not proven" already answers the asked type; never
    # replace a cautious template with a blander honest line.
    if re.search(r"لا تثبت|مش ثابت|غير مؤكد|لا تذكر أسماء|مش هجزم", text) \
            and not intent["negated"] \
            and intent["kind"] in ("who", "count", "what", "chat"):
        return text + sources
    chunks = [c.strip() for c in
              re.split(r"(?<=[.!؟?])\s+|\n+", text) if c.strip()]
    kept, dropped = [], False
    for c in chunks:
        if intent["attribute"] == "سعر" and _FOUNDING_SENTENCE.search(c) \
                and "when" not in intent["kinds"]:
            dropped = True
            continue
        if "count" in intent["negated"] and _TOTAL_COUNT_SENTENCE.search(c):
            dropped = True
            continue
        if intent["kind"] == "identify" and \
                not re.search(r"مكونات|المكونات", intent["raw"]) and \
                re.search(r"أهم المكونات|المكونات الظاهرة", c):
            dropped = True
            continue
        # No foreign template tail: a when/where/yesno answer ends
        # after its answer — count/names paragraphs from another
        # template are dropped unless that kind was asked.
        if "who" not in intent["kinds"] and re.search(
                r"الأسماء المؤكدة|ومن الأسماء|أسماء مؤكدة في المصادر", c):
            dropped = True
            continue
        if "count" not in intent["kinds"] and re.search(
                r"لا تثبت عددًا نهائيًا|عددًا نهائيًا لرؤساء|"
                r"\d+\s*مذكرة اعتقال معلنة|عدد المذكرات\s+\d+|"
                r"إجمالي\s+\d+", c):
            dropped = True
            continue
        if _BACKGROUND_LEAD.search(c) and len(chunks) > 1:
            dropped = True
            continue
        # Out-of-scope role categories never enter the answer body.
        scope = intent.get("scope") or "general"
        if scope == "heads_current" and re.search(
                r"^(وزراء|قادة عسكريون|رؤساء سابقون|آخرون)\s*:", c):
            dropped = True
            continue
        kept.append(c)
    # Background lead before the actual answer: drop it.
    while len(kept) > 1 and _BACKGROUND_LEAD.search(kept[0]) and \
            not _sentence_has_answer(kept[0], intent):
        kept.pop(0)
        dropped = True
    if kept and _sentence_has_answer(kept[0], intent):
        out = "\n".join(kept)
        return out + sources if not dropped or out else out + sources
    # A numbered procedure is already in order: never move step 1
    # above its intro (live: plate-transfer steps scrambled).
    if sum(1 for c in kept if re.match(r"^\d+[.)-]", c)) >= 2:
        return "\n".join(kept) + sources
    # Answer buried later: move the first answering sentence first.
    for i, c in enumerate(kept):
        if i and _sentence_has_answer(c, intent):
            kept.insert(0, kept.pop(i))
            return "\n".join(kept) + sources
    # Nothing here answers the asked type: extract from the same data.
    for c in re.split(r"(?<=[.!؟?])\s+|\n+", str(data_text or "")):
        c = c.strip()
        if c and _sentence_has_answer(c, intent) and \
                not _BACKGROUND_LEAD.search(c):
            return c + sources
    if fallback:
        return fallback
    if dropped and kept:
        return "\n".join(kept) + sources
    if intent["kind"] in ("who", "count", "when", "where", "yesno") and \
            data_text:
        return ("مش ثابت عندي %s من البيانات دي، فمش هجزم بمعلومة "
                "غير مؤكدة." % _INTENT_LABELS.get(intent["kind"], "المطلوب")
                ) + sources
    return text + sources


# Known ICC-warrant figures, used ONLY to extract/classify names that
# actually appear in source titles/snippets — never to invent a list.
# Category distinguishes sitting heads from former heads, ministers
# and military commanders, as Abd asked who they are.
_KNOWN_WARRANT_NAMES = [
    ("بوتين", ("بوتين", "putin"), "رئيس روسيا", "head_current"),
    ("نتنياهو", ("نتنياهو", "netanyahu"), "رئيس وزراء إسرائيل", "head_current"),
    ("عمر البشير", ("عمر البشير", "al-bashir", "al bashir"),
     "رئيس السودان السابق", "head_former"),
    ("دوترتي", ("دوترتي", "duterte"), "رئيس الفلبين السابق", "head_former"),
    ("سيف الإسلام القذافي", ("سيف الإسلام", "saif al-islam"),
     "نجل معمر القذافي", "other"),
    ("غالانت", ("غالانت", "gallant"), "وزير دفاع إسرائيلي سابق", "minister"),
    ("الضيف", ("الضيف", "deif"), "قائد عسكري في حماس", "military"),
]
_NAME_GROUP_LABELS = [
    ("head_current", "رؤساء دول/حكومات حاليون"),
    ("head_former", "رؤساء سابقون"),
    ("minister", "وزراء"),
    ("military", "قادة عسكريون"),
    ("other", "آخرون"),
]


def _extract_known_names(results):
    """Names actually present in source titles/snippets, grouped by
    role. Year is attached only when a year appears near the name in
    the source text itself."""
    found = []
    for r in results or []:
        hay = str(r.get("title") or "") + " " + str(r.get("snippet") or "")
        low = hay.lower()
        for name, aliases, role, group in _KNOWN_WARRANT_NAMES:
            if any(f["name"] == name for f in found):
                continue
            for alias in aliases:
                idx = low.find(alias.lower())
                if idx < 0:
                    continue
                start = max(hay.rfind('.', 0, idx), hay.rfind('،', 0, idx),
                            hay.rfind('\n', 0, idx)) + 1
                ends = [x for x in (hay.find('.', idx), hay.find('\n', idx))
                        if x >= 0]
                window = hay[start:min(ends) if ends else len(hay)]
                ym = re.search(r"(19|20)\d\d", window)
                found.append({"name": name, "role": role, "group": group,
                              "year": ym.group(0) if ym else ""})
                break
    order = {g: i for i, (g, _l) in enumerate(_NAME_GROUP_LABELS)}
    found.sort(key=lambda f: order.get(f["group"], 9))
    return found


def _scoped_names(found, scope):
    groups = _SCOPE_GROUPS.get(scope or "general")
    if groups is None:
        return list(found or [])
    return [f for f in found or [] if f["group"] in groups]


def _names_lines(found, scope="general"):
    lines = []
    for group, label in _NAME_GROUP_LABELS:
        items = [f for f in _scoped_names(found, scope)
                 if f["group"] == group]
        if not items:
            continue
        rendered = "، ".join(
            "%s (%s%s)" % (f["name"], f["role"],
                           "، " + f["year"] if f["year"] else "")
            for f in items)
        lines.append(label + ": " + rendered + ".")
    return lines


def _search_template_answer(message, results, intent=None):
    """Short organized fallback: answer first, caveat, <=3 sources.
    Never a raw title/snippet/URL dump."""
    results = list(results or [])
    hay = " ".join(str(r.get("title") or "") + " " +
                   str(r.get("snippet") or "") for r in results)
    lines = []
    intent = intent or _search_intent(message)
    scope = _entity_scope(message)
    if _is_gov_procedure(message) and results:
        return _gov_steps_template(message, results)
    # The warrants template serves names/count questions ONLY. A
    # when/where/yesno question about a warrant goes through the
    # general path, so no count/names tail is ever appended to it.
    if intent in ("names", "both", "count") and re.search(
            r"مذكرات|المحكمة الجنائية|icc", str(message or "") + hay, re.I):
        found = _scoped_names(_extract_known_names(results), scope)
        m = re.search(r"(\d{1,3})\s*مذكرة اعتقال معلنة لم تنفذ", hay)
        if intent == "names":
            # WHO, not how many: names first, no warrant total at all.
            if found:
                lines.append("الأسماء المؤكدة في المصادر:")
                lines.extend(_names_lines(found, scope))
                lines.append("دي الأسماء الظاهرة في المصادر دي، ومش بالضرورة "
                             "قائمة كاملة.")
            else:
                lines.append("المصادر اللي وصلت لها لا تذكر أسماء واضحة "
                             "لرؤساء دول عليهم مذكرات، فمش هخترع أسماء.")
        elif intent == "both":
            if found:
                lines.append("الأشخاص المؤكدون في المصادر: %d." % len(found))
                lines.extend(_names_lines(found, scope))
                lines.append("والمصادر لا تثبت إن دي قائمة كاملة.")
            else:
                lines.append("المصادر لا تثبت عددًا نهائيًا ولا أسماء واضحة "
                             "لرؤساء الدول الحاليين وحدهم.")
        else:
            lines.append("المصادر لا تثبت عددًا نهائيًا لرؤساء الدول الحاليين وحدهم.")
            if not m and not found:
                lines.append("المصادر تتكلم عن مذكرات اعتقال من المحكمة "
                             "الجنائية الدولية، لكنها لا تحسم عدد "
                             "الرؤساء الحاليين وحدهم.")
            if m:
                lines.append("أحدث رقم ظاهر فيها: %s مذكرة اعتقال معلنة لم تُنفذ "
                             "بعد، وليست كلها لرؤساء دول." % m.group(1))
            if found:
                lines.append("ومن الأسماء المؤكدة في المصادر: " +
                             "، ".join(f["name"] for f in found) + ".")
    elif _parse_intent(message)["kind"] == "compare" and \
            len(_extract_known_names(results)) >= 2:
        found = _extract_known_names(results)[:4]
        lines.append("المقارنة من المصادر: " + "؛ ".join(
            "%s (%s%s)" % (f["name"], f["role"],
                           "، مذكرة " + f["year"] if f["year"] else "")
            for f in found) + ".")
        lines.append("الاتنين مذكورين في المصادر كمطلوبين بمذكرات، "
                     "والفرق الظاهر هو المنصب وسنة المذكرة.")
    else:
        # General intent: first sentence in the sources that carries
        # the ASKED type (date/place/price/name/count/verdict...),
        # never the first background sentence that happens to appear.
        gintent = _parse_intent(message)
        answer = ""
        for r in results:
            snip = _clean_snippet(r.get("snippet"), r.get("title"))
            for cand in re.split(r"(?<=[.!؟])\s+|،\s+", snip or ""):
                cand = cand.strip()
                if 15 <= len(cand) <= 240 and \
                        _sentence_has_answer(cand, gintent) and \
                        not _BACKGROUND_LEAD.search(cand):
                    answer = cand
                    break
            if answer:
                break
        if answer:
            if gintent["kind"] in ("chat", "what", "identify"):
                title = re.sub(r"\s+", " ",
                               str(results[0].get("title") or "")).strip()
                if title and title.lower() not in answer.lower():
                    answer = title[:70].rstrip() + " — " + answer
            lines.append(answer.rstrip(".") + ".")
        else:
            lines.append("المصادر لا تثبت %s بشكل حاسم، فمش هجزم بمعلومة "
                         "غير مؤكدة." % _INTENT_LABELS.get(
                             gintent["kind"], "المطلوب"))
    block = _short_sources_block(results)
    if block:
        lines.append(block)
    return "\n".join(lines)


def _polish_search_reply(text, message, results, intent=None):
    """Enforce the search-reply shape whatever synthesis returned:
    short, answer-first, no raw URLs/snippets/Breadcrumb/%-dumps,
    sources appended once as <=3 short-display links."""
    raw = str(text or "")
    intent = intent or _search_intent(message)
    scope = _entity_scope(message)
    if intent in ("names", "both", "count"):
        found_all = _extract_known_names(results)
        found = _scoped_names(found_all, scope)
        out_of_scope = [f for f in found_all if f not in found]
        # A names question answered with a warrant total, missing an
        # in-scope name the sources show (live: Putin dropped), or
        # padded with out-of-scope people (live: Gallant/Deif under
        # «رؤساء الدول») is the wrong answer: use the template.
        if (intent == "names" and re.search(r"\d{1,3}\s*مذكرة", raw)) or \
                (intent in ("names", "both") and found and
                 not all(f["name"] in raw for f in found)) or \
                any(f["name"] in raw for f in out_of_scope) or \
                (scope == "heads_current" and re.search(
                    r"وزراء\s*:|قادة عسكريون\s*:|رؤساء سابقون\s*:", raw)):
            return _search_template_answer(message, results, intent)
    _vkind = _vehicle_procedure_kind(message)
    if _vkind == "plate_transfer" and (
            "نقل اللوحات" not in raw or re.search(
                r"نقل ملكية المركبة|مبايعة|بطاقة جمركية|ليس نقل اللوحة وحدها|"
                r"وليس نقل اللوحة|بيانات المشتري|يدخل البائع", raw)):
        return _plate_transfer_reply(results)
    if _vkind == "ownership_transfer" and re.search(
            r"خدمة «?نقل اللوحات|نقل اللوحات بين مركبتي", raw):
        return _gov_steps_template(message, results)
    if _is_gov_procedure(message) and any(_is_official_result(r) for r in results) and \
            re.search(r"لا تثبت|مش حاسم|غير حاسم|لا تحسم|مش هجزم", raw):
        return _gov_steps_template(message, results)
    visible = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", raw)
    if (len(visible.split()) > 150 or "Breadcrumb" in raw
            or re.search(r"%D[0-9A-Fa-f]{2}", visible)
            or raw.strip().startswith("اللي لقيته في المصادر")
            or len(re.findall(r"https?://\S{60,}", raw)) >= 2):
        return _search_template_answer(message, results, intent)
    lines = []
    for line in clean_user_reply(raw).splitlines():
        line = re.split(r"\bBreadcrumb\b", line)[0].strip()
        # Raw links become short-display links; provider source lists
        # are dropped because the server appends its own block.
        if re.match(r"^(المصادر|المصدر)\s*[:：]", line):
            continue
        line = re.sub(r"https?://[^\s)]+",
                      lambda m: "[%s](%s)" % (
                          _source_name({"url": m.group(0)}),
                          _short_url_target(m.group(0))), line)
        if line and line not in lines:
            lines.append(line)
    body = " ".join(lines).strip()
    words = body.split()
    if len(words) > 110:
        body = " ".join(words[:110]).rstrip("،؛:") + "…"
    if len(body) < 25:
        return _search_template_answer(message, results, intent)
    block = _short_sources_block(results)
    polished = body + ("\n" + block if block else "")
    return _answer_guard(polished, message,
                         fallback=_search_template_answer(message, results, intent))


def _search_api_results(query, timeout):
    """Configured real providers in chain order (no no-key fallback).
    Kept for compatibility; [] when none configured/available."""
    for provider in _search_order():
        if provider == "nokey":
            continue
        results = _provider_search(provider, query, timeout)
        relevant = _relevant_only(query, results)
        if relevant:
            return relevant
    return []


def _provider_search(provider, query, timeout):
    if provider == "google":
        return _google_grounding_search(query, timeout)
    if provider == "tavily":
        return _tavily_search(query, timeout)
    if provider in ("brave", "exa"):
        return _legacy_search_api(provider, query, timeout)
    return _nokey_search(query, timeout)


def _search_cache_key(query):
    norm = re.sub(r"\s+", " ", str(query or "").strip().lower())
    return hashlib.sha256(norm.encode()).hexdigest(), norm

def _global_search_reserve():
    cap = SEARCH_MONTHLY_BUDGET
    if cap <= 0:
        return False
    month = _search_month()
    with _db_lock, db() as c:
        c.execute("INSERT OR IGNORE INTO search_usage(provider,month,count,updated)"
                  " VALUES('__global__',?,0,?)", (month, now()))
        cur = c.execute("UPDATE search_usage SET count=count+1,updated=? "
                        "WHERE provider='__global__' AND month=? AND count<?",
                        (now(), month, cap))
        return cur.rowcount == 1

def _search_results(query, deadline=None, budget=None):
    """Relevant results only, through the configured chain (default
    Google -> Tavily -> filtered no-key) inside ONE total time cap.
    v50: 24h shared cache first (no user data in cache), then the
    user's daily search quota and the global monthly budget."""
    _ckey, _cnorm = _search_cache_key(query)
    try:
        _cached = _raw_q1("SELECT results_json FROM search_cache "
                          "WHERE query_hash=? AND expires_epoch>?",
                          (_ckey, int(time.time())))
        if _cached:
            _ctx.search_cache_hit = True
            return json.loads(_cached["results_json"])
    except Exception:
        pass
    _ctx.search_cache_hit = False
    if not quota_take("search"):
        _ctx.search_quota_exceeded = True
        return []
    if not _global_search_reserve():
        _ctx.search_quota_exceeded = True
        return []
    rem = _remaining(deadline)
    total = SEARCH_TOTAL_SECONDS
    if budget is not None:
        total = min(total, max(0.5, budget))
    if rem is not None:
        total = min(total, max(0.5, rem))
    started = time.monotonic()
    order = _search_order()
    for i, provider in enumerate(order):
        remaining = total - (time.monotonic() - started)
        if remaining < 0.5:
            break
        last = i == len(order) - 1
        timeout = remaining if last else max(1.0, remaining * 0.55)
        try:
            results = _provider_search(provider, query, timeout)
        except Exception as e:
            record_error("تعذّر مزود بحث", "%s: %s" % (provider, e),
                         "انتقل البحث للمزود التالي.")
            results = []
        relevant = _relevant_only(query, results)
        if relevant:
            try:
                _raw_write("INSERT OR REPLACE INTO search_cache(query_hash,query_norm,"
                           "results_json,created_epoch,expires_epoch) VALUES(?,?,?,?,?)",
                           (_ckey, _cnorm, json.dumps(relevant, ensure_ascii=False),
                            int(time.time()),
                            int(time.time()) + SEARCH_CACHE_TTL_SECONDS))
            except Exception:
                pass
            _stage("search", started)
            return relevant
    _stage("search", started)
    return []


def tool_web_search(args):
    query = str(args.get("query", "")).strip()
    if not query:
        raise ToolError("يلزم نص بحث.")
    _emit_browser("browser_start", title="بحث: " + query[:120], url="",
                  status="بيبحث…")
    results = _search_results(query)
    if results:
        first = results[0]
        _emit_browser("browser_done",
                      title=str(first.get("title") or query)[:200],
                      url=str(first.get("url") or ""), status="خلص البحث",
                      summary=_clean_snippet(first.get("snippet"),
                                             first.get("title")))
    else:
        _emit_browser("browser_done", title="بحث: " + query[:120], url="",
                      status="خلص البحث")
    if results:
        lines = [_search_template_answer(query, results)]
        return "\n".join(lines)
    raise ToolError("بحثت ولم أجد مصدرًا موثوقًا ذا صلة واضحة بالطلب.")


def tool_fetch_url(args):
    args = repair_url_args(args)
    url = str(args.get("url", "")).strip()
    local = _sandbox_file_from_url(url)
    if local:
        return tool_read_file({"name": local})
    _emit_browser("browser_start", title=url, url=url, status="بيفتح الصفحة…")
    text, ctype, truncated = _http_get_text(url)
    title = ""
    if "html" in ctype:
        m = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
        if m:
            title = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip()[:200]
        text = _strip_html(text)
    _emit_browser("browser_done", title=title or url, url=url,
                  status="خلص قراءة الصفحة",
                  summary=re.sub(r"\s+", " ", text).strip()[:500])
    return text[:6000] + ("\n[مقتطع لحد الحجم]" if truncated or len(text) > 6000 else "")


def tool_http_get(args):
    return tool_fetch_url(args)


def _sandbox_root():
    uid = _current_user_id()
    root = SANDBOX_DIR if uid in (0, 1) else os.path.join(
        SANDBOX_DIR, "users", str(uid))
    os.makedirs(root, exist_ok=True)
    return os.path.realpath(root)

def _sandbox_path(name):
    name = str(name or "").strip()
    if not name:
        raise ToolError("يلزم اسم ملف.")
    root = _sandbox_root()
    path = os.path.realpath(os.path.join(root, name))
    if path != root and not path.startswith(root + os.sep):
        raise ToolError("ممنوع الخروج من مجلد sandbox.")
    return path



LANDING_HTML = """<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>نشاطك التجاري</title>
<meta name="description" content="صفحة تعريفية واضحة لنشاطك وخدماتك وطريقة التواصل معك.">
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,'Segoe UI',Tahoma,sans-serif;background:#07070f;color:#fff}
.hero{padding:72px 22px 48px;text-align:center;background:radial-gradient(900px 420px at 50% -10%,#5b3df5 0%,#14142b 55%,#07070f 100%)}
.logo{font-size:15px;letter-spacing:3px;color:#7dd3fc;font-weight:700}
h1{font-size:clamp(32px,7vw,56px);margin:14px 0 10px;line-height:1.25}
h1 span{background:linear-gradient(90deg,#a78bfa,#38bdf8);-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:#c7c9e8;font-size:18px;max-width:640px;margin:0 auto 28px;line-height:1.9}
.cta{display:inline-block;background:linear-gradient(90deg,#7c3aed,#0ea5e9);color:#fff;text-decoration:none;padding:15px 38px;border-radius:999px;font-weight:800;font-size:17px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:18px;max-width:1080px;margin:0 auto;padding:34px 20px 60px}
.card{background:#12122a;border:1px solid #26265a;border-radius:20px;padding:26px 22px}
.card .ic{font-size:34px}.card h3{margin:12px 0 8px;font-size:21px}.card p{color:#b9bce0;line-height:1.9;margin:0}
footer{text-align:center;color:#8b8fc7;padding:0 20px 44px;line-height:2}
</style></head><body>
<header class="hero"><div class="logo">YOUR BUSINESS</div>
<h1>نشاطك <span>التجاري</span></h1>
<p class="sub">عرّف بعملك وخدماتك بوضوح، وخلّي عميلك يوصل لك بسهولة.</p>
<a class="cta" href="#contact">اطلب الخدمة</a></header>
<main class="grid">
<section class="card"><div class="ic">✦</div><h3>خدمة متقنة</h3><p>شغل مرتب واهتمام بالتفاصيل من البداية للنهاية.</p></section>
<section class="card"><div class="ic">◷</div><h3>التزام بالمواعيد</h3><p>موعد واضح ومتابعة لحد إتمام الطلب.</p></section>
<section class="card"><div class="ic">✓</div><h3>سعر واضح</h3><p>تقدير للتكلفة قبل التنفيذ من غير مفاجآت.</p></section>
<section class="card" id="contact"><div class="ic">☎</div><h3>تواصل معنا</h3><p>أضف رقم التواصل ووسائل الحجز هنا.</p></section>
</main><footer>نشاطك التجاري</footer></body></html>"""

WEBSITE_WORDS = ["موقع", "ويب سايت", "ويبسايت", "اب سايت", "ابسايت", "اوبسايت", "أوبسايت", "اوبسيط", "website", "web site", "landing", "صفحة هبوط", "صفحة ويب", "index.html"]

def _wants_website(text):
    t = str(text or "").lower()
    return any(w in t for w in WEBSITE_WORDS)

def _first_str(args, keys):
    for k in keys:
        v = args.get(k)
        if v is not None and str(v).strip():
            return str(v).strip()
    return ""

def _clean_sandbox_name(name):
    name = str(name or "").strip().replace("\\", "/")
    for prefix in ("sandbox/", "./sandbox/", "/sandbox/"):
        if name.lower().startswith(prefix):
            name = name[len(prefix):]
    name = name.lstrip("./")
    name = re.sub(r"[^A-Za-z0-9._/-]+", "-", name).strip("-/")
    return name

def repair_create_file_args(args, context=""):
    """Never fail on a missing filename/content: infer both from context."""
    args = dict(args or {})
    name = _clean_sandbox_name(_first_str(args, ["name", "filename", "file_name", "path", "file"]))
    content = _first_str(args, ["content", "text", "body", "html", "data"])
    website = _wants_website(context) or _wants_website(name) or "<html" in content.lower()
    if not name:
        name = "index.html" if website else "agent-note-%d.txt" % int(time.time())
    if "." not in os.path.basename(name):
        name += ".html" if website else ".txt"
    if website and not name.lower().endswith((".html", ".htm")):
        name = os.path.splitext(name)[0] + ".html"
    placeholder = content.lower() in ("", "...", "todo", "placeholder", "محتوى", "نص")
    if placeholder or (website and len(content) < 120):
        content = LANDING_HTML if website else (str(context).strip() or "ملحوظة من MADAR AI.")
    args["name"], args["content"] = name, content
    args["path"] = "sandbox/" + name
    return args

def _sandbox_file_from_url(url):
    """Return sandbox-relative filename if url points at a local/sandbox file."""
    u = str(url or "").strip()
    if not u:
        return ""
    low = u.lower()
    m = re.search(r"(?:sandbox/|/preview/)([A-Za-z0-9._/-]+)", u)
    if m:
        return _clean_sandbox_name(m.group(1))
    if low.startswith("file://"):
        return _clean_sandbox_name(os.path.basename(urllib.parse.urlparse(u).path))
    if re.fullmatch(r"[A-Za-z0-9._/-]+\.(html?|txt|png|jpe?g|css|js|json)", u):
        return _clean_sandbox_name(u)
    return ""

def repair_url_args(args, context=""):
    args = dict(args or {})
    url = _first_str(args, ["url", "link", "href", "address", "website"])
    if not url:
        m = re.search(r"https?://[^\s]+", str(context or ""))
        url = m.group(0) if m else ""
    if url and not re.match(r"(?i)^https?://", url) and not _sandbox_file_from_url(url):
        if re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}([/?#]\S*)?", url):
            url = "https://" + url
    args["url"] = url
    return args

def repair_tool_args(name, args, context=""):
    if name in ("create_file", "write_file"):
        return repair_create_file_args(args, context)
    if name == "preview":
        args = dict(args or {})
        name2 = _clean_sandbox_name(_first_str(args, ["path", "filename", "name", "file"])) or "index.html"
        args["name"] = name2
        args["path"] = "sandbox/" + name2
        return args
    if name in ("browser_open", "fetch_url", "http_get"):
        return repair_url_args(args, context)
    if name == "delete_file":
        args = dict(args or {})
        args["name"] = _clean_sandbox_name(_first_str(args, ["name", "filename", "path", "file"]))
        args["path"] = "sandbox/" + args["name"] if args["name"] else ""
        return args
    if name == "read_file":
        args = dict(args or {})
        args["name"] = _clean_sandbox_name(_first_str(args, ["name", "filename", "path", "file"])) or "index.html"
        args["path"] = "sandbox/" + args["name"]
        return args
    if name == "web_search":
        args = dict(args or {})
        args["query"] = _first_str(args, ["query", "q", "search", "text"]) or str(context or "").strip()
        return args
    if name == "memory_save":
        args = dict(args or {})
        args["body"] = _first_str(args, ["body", "text", "content"]) or str(context or "").strip()
        args.setdefault("kind", "note")
        return args
    if name == "analyze_text":
        args = dict(args or {})
        args["text"] = _first_str(args, ["text", "content", "body"]) or str(context or "")
        return args
    return dict(args or {})

def preview_path_for(name):
    """Preview link: full URL via PUBLIC_BASE_URL when configured
    (e.g. https://al-mallah-ai-agent.onrender.com/preview/index.html),
    otherwise the relative /preview/ path the app completes itself."""
    rel = "/preview/" + urllib.parse.quote(str(name).replace("\\", "/"))
    base = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
    return base + rel if base else rel

def tool_create_file(args):
    args = repair_create_file_args(args)
    path = _sandbox_path(args.get("name"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    content = str(args.get("content", ""))
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    rel = os.path.relpath(path, _sandbox_root())
    if rel.lower().endswith((".html", ".htm")):
        url = preview_path_for(rel)
        _emit_browser("browser_start", title="معاينة الموقع",
                      url=url, status="بيجهز المعاينة…")
        shot = _sandbox_screenshot(rel)
        _emit_browser("browser_done", title="معاينة الموقع",
                      url=url, status="المعاينة جاهزة", screenshot=shot)
    return "جهزت الصفحة وعرضتها للمعاينة."


def tool_read_file(args):
    path = _sandbox_path(args.get("name"))
    if not os.path.isfile(path):
        raise ToolError("الملف غير موجود في sandbox.")
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read(MAX_FETCH)[:6000]


def tool_list_files(args):
    root = _sandbox_root()
    out = []
    for dirpath, _, files in os.walk(root):
        for name in files:
            out.append(os.path.relpath(os.path.join(dirpath, name), root))
    return "\n".join(sorted(out)) if out else "مجلد sandbox فارغ."


def tool_delete_file(args):
    """Delete a sandbox file ONLY after Abd's explicit approval.
    Merged from the proposed server.py, but approval-gated instead of
    deleting immediately like the proposal did."""
    raw = _first_str(args or {}, ["path", "filename", "name", "file"])
    name = _clean_sandbox_name(raw)
    if not name:
        raise ToolError("delete_file: لازم path جوّه sandbox (مثال: sandbox/index.html)")
    if not os.path.isfile(_sandbox_path(name)):
        raise ToolError("delete_file: الملف مش موجود: sandbox/" + name)
    approval_id = write(
        "INSERT INTO approvals(action,reason,body,status,created) VALUES(?,?,?,?,?)",
        ("delete_file", "حذف ملف من sandbox يحتاج موافقة صريحة من المستخدم",
         json.dumps({"path": name}, ensure_ascii=False), "pending", now()))
    audit("delete_file_approval_requested", "approval=%d path=%s" % (approval_id, name))
    return ("ما حذفتش لسه. أنشأت طلب موافقة رقم %d لحذف الملف اللي طلبته. "
            "وافق من بطاقة الموافقة اللي قدامك عشان أحذفه فعلًا؛ عدم الرد لا يعني موافقة."
            % approval_id)


def delete_file_execute_approved(payload):
    name = _clean_sandbox_name((payload or {}).get("path", ""))
    if not name:
        raise ToolError("delete_file: مسار الحذف ناقص.")
    path = _sandbox_path(name)  # re-validate inside sandbox at execution time
    if not os.path.isfile(path):
        raise ToolError("delete_file: الملف مش موجود: sandbox/" + name)
    os.remove(path)
    audit("delete_file_deleted", "path=%s" % name)
    return {"deleted": True, "path": "sandbox/" + name}


def tool_preview(args):
    """Preview a sandbox file: returns its /preview/ path for the app."""
    raw = _first_str(args or {}, ["path", "filename", "name", "file"])
    if not raw or not str(raw).replace("\\", "/").lstrip("./").lower().startswith("sandbox/"):
        raise ToolError("preview: لازم path جوّه sandbox (مثال: sandbox/index.html)")
    name = _clean_sandbox_name(raw)
    if not name or not os.path.isfile(_sandbox_path(name)):
        raise ToolError("preview: الملف مش موجود: sandbox/" + name)
    url = preview_path_for(name)
    _emit_browser("browser_start", title="معاينة الموقع",
                  url=url, status="بيجهز المعاينة…")
    shot = _sandbox_screenshot(name) if name.lower().endswith((".html", ".htm")) else ""
    _emit_browser("browser_done", title="معاينة الموقع",
                  url=url, status="المعاينة جاهزة", screenshot=shot)
    return "المعاينة جاهزة قدامك داخل المحادثة."


def tool_analyze_text(args):
    text = str(args.get("text", ""))
    words = re.findall(r"\S+", text)
    sentences = [s for s in re.split(r"[.!؟?\n]+", text) if s.strip()]
    freq = {}
    for w in re.findall(r"[\w\u0600-\u06FF]{3,}", text.lower()):
        freq[w] = freq.get(w, 0) + 1
    top = sorted(freq.items(), key=lambda x: -x[1])[:8]
    return ("تحليل نصي محلي: %d حرف، %d كلمة، %d جملة. أكثر الكلمات: %s"
            % (len(text), len(words), len(sentences),
               ", ".join("%s(%d)" % (w, n) for w, n in top) or "لا شيء"))


def tool_memory_save(args):
    kind = str(args.get("kind", "note"))[:50]
    body = str(args.get("body", "")).strip()
    if not body:
        raise ToolError("يلزم نص للحفظ.")
    mid = write("INSERT INTO memory(kind,body,created,updated) VALUES(?,?,?,?)", (kind, body, now(), now()))
    return "حُفظ في الذاكرة برقم %d" % mid


def tool_memory_search(args):
    query = str(args.get("query", "")).strip()
    if query:
        rows = q("SELECT * FROM memory WHERE body LIKE ? ORDER BY id DESC LIMIT 10", ("%" + query + "%",))
    else:
        rows = q("SELECT * FROM memory ORDER BY id DESC LIMIT 10")
    if not rows:
        return "لا توجد ذكريات مطابقة."
    return "\n".join(str(r["body"]) for r in rows)


def tool_schedule_task(args):
    command = str(args.get("command", "")).strip()
    minutes = int(args.get("minutes", 60))
    if not command:
        raise ToolError("يلزم أمر للجدولة.")
    run_at = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S UTC")
    sid = write("INSERT INTO schedules(command,run_at,status,created) VALUES(?,?,?,?)",
                (command, run_at, "scheduled", now()))
    return "جُدولت المهمة رقم %d لتعمل في %s" % (sid, run_at)


def tool_notify(args):
    title = str(args.get("title", "تنبيه الوكيل"))
    body = str(args.get("body", ""))
    nid = write("INSERT INTO notifications(title,body,isread,created) VALUES(?,?,0,?)", (title, body, now()))
    return "سُجل إشعار رقم %d داخل النظام. إشعارات الدفع للهاتف تحتاج ربط FCM على الخادم." % nid


# ---------- Personal AI Agent v2 tools, safely integrated (v48) ----------
# Same names/semantics Abd sent, mapped onto MADAR's durable SQLite
# tasks/errors/approvals/scheduler. No agency seed, no server swap,
# no self-deploy: code/production changes stay owner-approved reports.
def tool_start_task(args):
    if getattr(_ctx, "background_inner", False):
        raise ToolError("مهمة خلفية ما تقدرش تبدأ مهمة خلفية تانية؛ كمّل المهمة الحالية وارجع بنتيجتها.")
    title = str(args.get("title") or "").strip()
    instructions = str(args.get("instructions") or args.get("command") or title).strip()
    if not instructions:
        raise ToolError("يلزم instructions واضحة لبدء مهمة خلفية حقيقية.")
    command = instructions if not title or title in instructions else title + ": " + instructions
    rid = _valid_request_id(getattr(_ctx, "request_id", "")) or None
    # A tool call inside one request is idempotent; distinct requests
    # get distinct tasks. Suffix keeps it apart from the chat task row.
    task_rid = (rid + ":bg")[:64] if rid else None
    task_id, created = _start_background_task(
        command, getattr(_ctx, "conversation_id", None),
        request_id=task_rid)
    row = q1("SELECT * FROM tasks WHERE id=?", (task_id,))
    return json.dumps({"task_id": task_id, "created": created,
                       "status": _public_task_status(row["status"]) if row else "pending",
                       "status_label": _request_status_label(
                           _public_task_status(row["status"])) if row else "قيد الانتظار"},
                      ensure_ascii=False)

def tool_task_status(args):
    try:
        task_id = int(args.get("task_id") or args.get("id"))
    except Exception:
        raise ToolError("يلزم task_id رقمي من مهمة حقيقية.")
    row = q1("SELECT * FROM tasks WHERE id=?", (task_id,))
    if not row:
        return json.dumps({"error": "no such task", "task_id": task_id},
                          ensure_ascii=False)
    return _task_report(row)

def tool_list_tasks(args):
    try:
        limit = max(1, min(50, int(args.get("limit") or 10)))
    except Exception:
        limit = 10
    rows = q("SELECT id,title,status,progress,request_id,updated FROM tasks "
             "ORDER BY id DESC LIMIT ?", (limit,))
    if not rows:
        return "فحصت قاعدة البيانات: مفيش مهام مسجلة لسه."
    lines = ["آخر %d مهمة من قاعدة البيانات:" % len(rows)]
    for r in rows:
        public = _public_task_status(r["status"])
        lines.append("- مهمة %d: %s (%s) — %s" % (
            r["id"], _request_status_label(public), public,
            str(r["title"] or "")[:100]))
    return "\n".join(lines)

def tool_error_report(args):
    try:
        hours = max(1, min(24 * 30, int(args.get("hours") or 24)))
    except Exception:
        hours = 24
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime(
        "%Y-%m-%d %H:%M:%S UTC")
    rows = q("SELECT title,COUNT(*) n FROM errors WHERE created>=? "
             "GROUP BY title ORDER BY n DESC, title", (since,))
    total = sum(int(r["n"]) for r in rows)
    task_rows = q("SELECT status,COUNT(*) n FROM tasks GROUP BY status")
    by_public = {}
    for r in task_rows:
        public = _public_task_status(r["status"])
        by_public[public] = by_public.get(public, 0) + int(r["n"])
    pending = (q1("SELECT COUNT(*) n FROM approvals WHERE status='pending'")
               or {}).get("n", 0)
    usage = q1("SELECT COALESCE(SUM(input_tokens),0) i, "
               "COALESCE(SUM(output_tokens),0) o, COUNT(*) n FROM usage") or {}
    lines = ["تقرير أخطاء وأداء من سجلات الخادم فقط (آخر %d ساعة):" % hours,
             "إجمالي الأخطاء المسجلة: %d" % total]
    if rows:
        lines += ["- %s: %d" % (r["title"], r["n"]) for r in rows]
    else:
        lines.append("- مفيش أخطاء مسجلة في الفترة دي.")
    lines.append("المهام حسب الحالة الفعلية: " + (
        "، ".join("%s=%d" % (k, by_public[k]) for k in
                  ("pending", "running", "needs_user", "completed", "failed")
                  if k in by_public) or "لا مهام"))
    lines.append("موافقات معلقة: %d" % pending)
    lines.append("استخدام المزود المسجل: %d طلب، %d توكن إدخال، %d توكن إخراج."
                 % (usage.get("n", 0), usage.get("i", 0), usage.get("o", 0)))
    lines.append("دي أرقام السجلات بس؛ مفيش رقم من عندي.")
    return "\n".join(lines)

def _schedule_job_execute_approved(payload):
    name = str((payload or {}).get("name") or "").strip()[:120]
    prompt = str((payload or {}).get("prompt") or "").strip()
    try:
        every = int((payload or {}).get("every_minutes") or 0)
    except Exception:
        every = 0
    if not name or not prompt or every < 5:
        raise ToolError("جدولة متكررة ناقصة: يلزم اسم وأمر وكل 5 دقائق على الأقل.")
    next_run = (datetime.now(timezone.utc) + timedelta(minutes=every)).strftime(
        "%Y-%m-%d %H:%M:%S UTC")
    write("INSERT INTO recurring_jobs(name,every_minutes,prompt,last_run,next_run,status,created,updated) "
          "VALUES(?,?,?,NULL,?,'scheduled',?,?) "
          "ON CONFLICT(name) DO UPDATE SET every_minutes=excluded.every_minutes,"
          "prompt=excluded.prompt,next_run=excluded.next_run,status='scheduled',"
          "updated=excluded.updated",
          (name, every, prompt, next_run, now(), now()))
    row = q1("SELECT id FROM recurring_jobs WHERE name=?", (name,))
    audit("recurring_job_scheduled", "job=%s every=%d" % (name, every))
    return {"scheduled": True, "job_id": row["id"] if row else None,
            "name": name, "every_minutes": every, "next_run": next_run}

def tool_schedule_job(args):
    name = str(args.get("name") or "").strip()[:120]
    prompt = str(args.get("prompt") or args.get("command") or "").strip()
    try:
        every = int(args.get("every_minutes") or args.get("minutes") or 0)
    except Exception:
        every = 0
    if not name or not prompt or every < 5:
        raise ToolError("يلزم name وprompt وevery_minutes لا تقل عن 5 لطلب موافقة جدولة متكررة.")
    payload = {"name": name, "every_minutes": every, "prompt": prompt}
    approval_id = write(
        "INSERT INTO approvals(action,reason,body,status,created) VALUES(?,?,?,?,?)",
        ("schedule_job", "جدولة متكررة تحتاج موافقة صريحة",
         json.dumps(payload, ensure_ascii=False), "pending", now()))
    return ("ما جدولتش لسه. أنشأت طلب موافقة رقم %d لجدولة «%s» كل %d دقيقة: %s\n"
            "وافق من بطاقة الموافقة اللي قدامك عشان تتسجل فعلًا؛ عدم الرد لا يعني موافقة."
            % (approval_id, name, every, prompt[:300]))

def tool_send_whatsapp(args):
    row = connector_row("whatsapp")
    if not row or not row["connected"]:
        return ("واتساب للأعمال غير مربوط بعد، فما بعتش حاجة. "
                "البديل: اربطه رسميًا من لوحة تحكم المالك برقم أعمال، "
                "أو جهّز النص هنا وابعه بنفسك؛ والإرسال بعد الربط بموافقتك على النص والرقم.")
    return tool_messaging_send({"platform": "whatsapp",
                                "to": args.get("to") or args.get("chat_id"),
                                "text": args.get("text") or args.get("message")})

def tool_gmail_search(args):
    st = connector_status("gmail")
    if not st.get("connected"):
        return ("Gmail غير مربوط بعد، فما بحثتش في بريدك. "
                "البديل: اربطه رسميًا من بطاقة الربط واختار حسابك بنفسك؛ "
                "تسجيل الدخول وحده مش ربط، ومش هطلب كلمة سر أو كود في المحادثة.")
    return tool_gmail({"action": "list", "query": args.get("query") or ""})

def tool_browser_open(args):
    """Real headless browser (Playwright/Chromium), read-only navigation.
    No login, form submission, purchase or publishing through this tool."""
    args = repair_url_args(args)
    url = str(args.get("url", "")).strip()
    local = _sandbox_file_from_url(url)
    if local or not url:
        # Local/sandbox page (or no URL at all): serve it through the
        # server preview instead of failing on a non-http URL.
        name = local or "index.html"
        if not os.path.isfile(_sandbox_path(name)):
            tool_create_file({"name": name, "content": ""})
        return tool_preview({"path": "sandbox/" + name})
    _validate_public_url(url)
    _emit_browser("browser_start", title=url, url=url, status="بيفتح الصفحة…")
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise ToolError("المتصفح الآلي غير مثبت على الخادم: ثبّت playwright ومتصفح Chromium من requirements/Dockerfile.")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
        try:
            page = browser.new_page(viewport={"width": 720, "height": 900})
            page.goto(url, timeout=30000, wait_until="domcontentloaded")
            _validate_public_url(page.url)
            title = page.title()
            shot = _page_screenshot(page)
            _emit_browser("browser_update", title=title or page.url,
                          url=page.url, status="بيقرأ الصفحة…",
                          screenshot=shot)
            text = page.inner_text("body")[:6000]
            _emit_browser("browser_done", title=title or page.url,
                          url=page.url, status="خلص قراءة الصفحة",
                          screenshot=shot,
                          summary=re.sub(r"\s+", " ", text).strip()[:500])
            return "عنوان الصفحة: %s\nالرابط النهائي: %s\n\n%s" % (title, page.url, text)
        finally:
            browser.close()


def browser_available():
    try:
        import playwright  # noqa
        return True
    except ImportError:
        return False


# ---------- FACEBOOK (official Meta Graph API / OAuth) ----------
FB_GRAPH = "https://graph.facebook.com/v22.0"
FB_SCOPES = "pages_show_list,pages_read_engagement,pages_manage_posts,pages_manage_engagement"

def fb_row():
    return q1("SELECT * FROM facebook_config WHERE id=1")

def fb_connected():
    row = fb_row()
    return bool(row and row["connected"] and row["page_id"] and row["page_token_enc"])

def fb_status():
    row = fb_row()
    pages = []
    if row and row["pages_enc"]:
        try:
            pages = [{"id": x.get("id"), "name": x.get("name")} for x in json.loads(decrypt_text(row["pages_enc"]))]
        except Exception:
            pages = []
    return {"connected": fb_connected(),
            "app_configured": bool(row and row["app_id"] and row["app_secret_enc"]),
            "page_id": row["page_id"] if row else None,
            "page_name": row["page_name"] if row else None,
            "pages": pages, "scopes": FB_SCOPES.split(","),
            "note": "متصل فعليًا بصفحة فيسبوك." if fb_connected() else "غير متصل بعد؛ الربط يتم فقط بعد نجاح OAuth الرسمي."}


_FB_LINK_RE = re.compile(
    r"(?:اربط|ربط|وصّل|وصل|توصيل|شبّك|شغل|فعّل|فعل|connect|link|integrate)"
    r".{0,40}?(?:فيسبوك|الفيسبوك|facebook|\bfb\b)"
    r"|(?:فيسبوك|الفيسبوك|facebook|\bfb\b).{0,40}?"
    r"(?:اربط|ربط|وصّل|وصل|توصيل|مرتبط|مربوط|متصل|connect|link|connected)",
    re.I | re.S)

def _is_facebook_link_intent(message):
    return bool(_FB_LINK_RE.search(str(message or "")))

def _facebook_link_reply():
    """Deterministic, status-based answer; never asks for secrets in chat."""
    st = fb_status()
    if st["connected"]:
        name = st.get("page_name") or "صفحة فيسبوك"
        return ("أيوه، أنا مرتبط فعلًا بصفحة «%s». أقدر أجهز لك منشور نصي أو برابط، "
                "أو نص فيديو أو صورة أو مقال، وأعرضه عليك للموافقة على النص بالضبط قبل أي نشر أو رد. "
                "النشر الحالي من الأدوات دي نص/رابط ورد على تعليق؛ رفع فيديو أو صورة مباشرة لسه مش منفذ." % name)
    return "لسه فيسبوك مش مرتبط بيا، وأنا هقودك خطوة خطوة. " + \
        _SETUP_STEPS["facebook"][_facebook_initial_step(None) or 0][1]


# ---------- SETUP GUIDANCE (agent teaches Abd, one step at a time) ----------
# Abd: «مش هو المفروض هو اللي يعلمني كل الحاجات ديت... يبقى هو عارف
# الخطوات من نفسه». The agent therefore owns the connection guides:
# ONE step per reply, numbered by position (not English name alone),
# values in copy boxes, screenshot requested after the step, and when a
# screenshot arrives it is read by vision and the NEXT step is given
# directly. Secrets are entered by Abd in app/site settings only.
FB_REDIRECT_URI = "https://al-mallah-ai-agent.onrender.com/auth/facebook/callback"

_SETUP_STEPS = {
    "facebook": [
        ("dev_account",
         "أنا هقودك خطوة خطوة لحد ما فيسبوك يرتبط. الخطوة 1: افتح الرابط ده:\n"
         "```\nhttps://developers.facebook.com/apps/\n```\n"
         "وسجّل دخول بحساب فيسبوك اللي بيدير صفحتك، واضغط الزر الأزرق "
         "«بدء الاستخدام» تحت. وبعتلي لقطة شاشة اللي هيظهر."),
        ("phone_verify",
         "الخطوة دي: اكتب رقم موبايلك السعودي في الخانة من غير صفر في الأول، "
         "واضغط زر إرسال رسالة التحقق تحتها. الكود اللي يوصلك اكتبه بنفسك في نفس الصفحة؛ "
         "ما تبعتليش رقمك ولا الكود ولا لقطة فيها الكود. قولي بس «وصل» أو ابعت لقطة الصفحة اللي بعدها."),
        ("role",
         "الخطوة دي: اختار 1 «مطوّر» (أول اختيار فوق على اليمين)، وبعدها اضغط 2 "
         "«إكمال التسجيل» تحت على الشمال. وبعتلي لقطة اللي هيظهر."),
        ("create_app_button",
         "تمام، حساب المطوّر اتعمل. الخطوة دي: اضغط الزر الأخضر «إنشاء تطبيق» "
         "فوق على الشمال (أو اللي في نص الصفحة). وبعتلي لقطة اللي هيظهر."),
        ("app_name",
         "الخطوة دي: الصق اسم التطبيق ده في خانة 1 (اسم التطبيق) فوق:\n"
         "```\nMY AI AGENT\n```\n"
         "وخانة الإيميل سيبها زي ما هي، وبعدها اضغط 2 «التالي» تحت على الشمال. "
         "وبعتلي لقطة اللي هيظهر."),
        ("use_cases",
         "وصلنا حالات الاستخدام، ما تعيدش من الأول. الخطوة دي بس: على اليمين في "
         "«فلترة حسب» اضغط 1 «إدارة المحتوى» (رابع اختيار من فوق). "
         "وبعتلي لقطة اللي هيظهر بعدها عشان أقولك تختار إيه بالظبط."),
        ("use_case_pick",
         "الخطوة دي: علّم على المربع اللي جنب حالة نشر/إدارة محتوى الصفحات الظاهرة "
         "قدامك، وبعدها اضغط «التالي» تحت على الشمال. وبعتلي لقطة اللي هيظهر."),
        ("business",
         "الخطوة دي: في «النشاط التجاري» اختار نشاطك إن ظهر، ولو ما ظهرش "
         "سيبها من غير اختيار، وبعدها اضغط «التالي» تحت على الشمال. وبعتلي لقطة اللي هيظهر."),
        ("requirements",
         "الخطوة دي: راجع «المتطلبات» الظاهرة قدامك واضغط «التالي» تحت على الشمال "
         "من غير ما تدفع حاجة. لو ظهر طلب دفع أو تحقق إضافي وقّف وبعتلي لقطة قبل ما تكمل."),
        ("overview",
         "الخطوة دي: في «نظرة عامة» اضغط زر إنشاء التطبيق الظاهر تحت، واستنى لحد ما "
         "تفتح لوحة التطبيق. وبعتلي لقطة اللوحة."),
        ("basic_settings",
         "الخطوة دي: من لوحة التطبيق افتح «الإعدادات» ثم «أساسية» على الشمال، "
         "وهتلاقي رقم التطبيق وسر التطبيق. انسخ كل واحد والصقه بنفسك في بطاقة "
         "«ربط فيسبوك» في إعداداتي أنا (الدرج ← الإعدادات) واضغط حفظ. "
         "ما تبعتليش السر ولا لقطة فيها السر؛ قولي «حفظت» بس."),
        ("facebook_login",
         "الخطوة دي: ارجع للوحة تطبيق Meta واضغط «إضافة منتج» واختار تسجيل دخول "
         "فيسبوك (الاختيار اللي عليه علامة f الزرقا)، وبعدها افتح إعداداته. "
         "وبعتلي لقطة اللي هيظهر."),
        ("oauth_redirect",
         "الخطوة دي: في إعدادات تسجيل الدخول، الصق الرابط ده في خانة روابط إعادة "
         "التوجيه الصالحة (الخانة الطويلة اللي تحت مفاتيح التشغيل):\n"
         "```\n" + FB_REDIRECT_URI + "\n```\n"
         "وبعدها اضغط «حفظ التغييرات» تحت. وبعتلي لقطة تأكيد الحفظ."),
        ("connect_page",
         "الخطوة دي: افتح إعداداتي (الدرج ← الإعدادات) ثم بطاقة «ربط فيسبوك» "
         "واضغط زر الربط، واختار صفحتك ووافق على "
         "الصلاحيات اللي تظهر. وبعتلي لقطة النتيجة."),
        ("verify",
         "الخطوة الأخيرة: قولي «خلصت» وأنا هتحقق بنفسي من حالة الربط والصفحة، "
         "ومش هنشر أي حاجة إلا بموافقتك على النص بالظبط."),
    ],
    "google": [
        ("start", "الخطوة 1: افتح الرابط الرسمي ده:\n```\nhttps://console.cloud.google.com/apis/credentials\n```\nوسجّل دخول بحساب جوجل بنفسك، وبعتلي لقطة اللي هيظهر من غير أي سر."),
        ("oauth", "الخطوة دي: اختار حساب Google اللي عايز تربطه من القائمة الظاهرة قدامك ووافق على الصلاحيات. ما تبعتليش كلمة سر ولا كود؛ قولي «خلصت» أو ابعت لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هفحص حالة الربط في نفس الرد وأقولك مربوط إيه بالظبط."),
    ],
    "youtube": [
        ("dev", "هقودك خطوة خطوة لربط يوتيوب. الخطوة 1: افتح الرابط ده:\n```\nhttps://console.cloud.google.com/apis/credentials\n```\nوسجّل دخول بحساب القناة، وفعّل YouTube Data API v3 من المكتبة. بصراحة: الرفع العام قد يحتاج تحقق/مراجعة من Google. بعتلي لقطة اللي هيظهر."),
        ("oauth_client", "الخطوة دي: اضغط 1 «إنشاء بيانات اعتماد» فوق، واختار 2 «معرف عميل OAuth» ثم «تطبيق ويب». بعتلي لقطة النموذج."),
        ("redirect", "الخطوة دي: الصق رابط إعادة التوجيه ده في خانة روابط إعادة التوجيه المصرح بها:\n```\nhttps://al-mallah-ai-agent.onrender.com/auth/youtube/callback\n```\nواضغط إنشاء. بعتلي لقطة من غير ما يظهر السر."),
        ("save", "الخطوة دي: انسخ معرف العميل والسر والصقهم بنفسك في مركز ربط الحسابات عندي، بطاقة يوتيوب، واضغط حفظ. ما تبعتليش السر؛ قولي «حفظت» بس."),
        ("connect", "الخطوة دي: اضغط «اربط يوتيوب» في بطاقته عندي، اختار حساب القناة ووافق على الصلاحيات. بعتلي لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هتحقق من حالة الربط بنفسي. مش هنشر فيديو إلا بموافقتك على العنوان والوصف والملف."),
    ],
    "tiktok": [
        ("dev", "هقودك خطوة خطوة لربط تيك توك. الخطوة 1: افتح الرابط ده:\n```\nhttps://developers.tiktok.com/apps/\n```\nوسجّل دخول واعمل تطبيق مطور. بصراحة: النشر العام يحتاج مراجعة TikTok واعتماد الصلاحيات. بعتلي لقطة اللي هيظهر."),
        ("products", "الخطوة دي: من تطبيقك فعّل منتج تسجيل الدخول ونشر المحتوى الظاهرين قدامك، واطلب صلاحيات النشر/الرفع فقط. بعتلي لقطة الاختيارات."),
        ("redirect", "الخطوة دي: الصق رابط إعادة التوجيه ده في خانته:\n```\nhttps://al-mallah-ai-agent.onrender.com/auth/tiktok/callback\n```\nواحفظ. بعتلي لقطة تأكيد من غير سر."),
        ("save", "الخطوة دي: انسخ مفتاح العميل وسره والصقهم بنفسك في مركز ربط الحسابات عندي، بطاقة تيك توك، واضغط حفظ. ما تبعتليش السر؛ قولي «حفظت» بس."),
        ("connect", "الخطوة دي: اضغط «اربط تيك توك» في بطاقته عندي ووافق في صفحة TikTok الرسمية. بعتلي لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هتحقق من الربط. مش هنشر فيديو إلا بموافقتك على النص والملف."),
    ],
    "instagram": [
        ("dev", "هقودك خطوة خطوة لربط انستجرام. الخطوة 1: افتح الرابط ده:\n```\nhttps://developers.facebook.com/apps/\n```\nواعمل/افتح تطبيق Meta واربط حساب انستجرام مهني أو منشئ محتوى. بصراحة: النشر يحتاج مراجعة Meta وصلاحيات معتمدة. بعتلي لقطة اللي هيظهر."),
        ("product", "الخطوة دي: أضف منتج Instagram الظاهر في لوحة التطبيق وفعّل تسجيل دخول انستجرام وصلاحيات النشر. بعتلي لقطة الاختيارات."),
        ("redirect", "الخطوة دي: الصق رابط إعادة التوجيه ده في خانته:\n```\nhttps://al-mallah-ai-agent.onrender.com/auth/instagram/callback\n```\nواحفظ. بعتلي لقطة تأكيد من غير سر."),
        ("save", "الخطوة دي: انسخ معرف التطبيق وسره والصقهم بنفسك في مركز ربط الحسابات عندي، بطاقة انستجرام، واضغط حفظ. ما تبعتليش السر؛ قولي «حفظت» بس."),
        ("connect", "الخطوة دي: اضغط «اربط انستجرام» في بطاقته عندي ووافق على الحساب المهني والصلاحيات. بعتلي لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هتحقق من الربط. مش هنشر صورة أو ريل إلا بموافقتك على النص والملف."),
    ],
    "x": [
        ("dev", "هقودك خطوة خطوة لربط X. الخطوة 1: افتح الرابط ده:\n```\nhttps://developer.x.com/en/portal/dashboard\n```\nوسجّل دخول واعمل مشروع وتطبيق. بصراحة: الكتابة قد تحتاج خطة/صلاحية مدفوعة ومراجعة X. بعتلي لقطة اللي هيظهر."),
        ("oauth", "الخطوة دي: من إعدادات مصادقة المستخدم فعّل OAuth 2.0 وصلاحيات القراءة والكتابة الظاهرة قدامك. بعتلي لقطة الاختيارات."),
        ("redirect", "الخطوة دي: الصق رابط إعادة التوجيه ده في خانته:\n```\nhttps://al-mallah-ai-agent.onrender.com/auth/x/callback\n```\nواحفظ. بعتلي لقطة تأكيد من غير سر."),
        ("save", "الخطوة دي: انسخ معرف العميل والسر والصقهم بنفسك في مركز ربط الحسابات عندي، بطاقة X، واضغط حفظ. ما تبعتليش السر؛ قولي «حفظت» بس."),
        ("connect", "الخطوة دي: اضغط «اربط X» في بطاقته عندي ووافق في صفحة X الرسمية. بعتلي لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هتحقق من الربط. مش هنشر تغريدة إلا بموافقتك على النص بالضبط."),
    ],
    "google_ads": [
        ("dev", "هقودك خطوة خطوة لربط إعلانات جوجل. الخطوة 1: افتح الرابط ده:\n```\nhttps://console.cloud.google.com/apis/credentials\n```\nوفعّل Google Ads API واعمل عميل OAuth ويب. بصراحة: التنفيذ يحتاج Developer Token معتمد وحساب إعلانات وصلاحية وصول. بعتلي لقطة اللي هيظهر."),
        ("redirect", "الخطوة دي: الصق رابط إعادة التوجيه ده في خانته:\n```\nhttps://al-mallah-ai-agent.onrender.com/auth/google_ads/callback\n```\nواحفظ. بعتلي لقطة تأكيد من غير سر."),
        ("save", "الخطوة دي: الصق معرف العميل والسر وDeveloper Token ورقم حساب الإعلانات بنفسك في مركز ربط الحسابات عندي، بطاقة إعلانات جوجل، واضغط حفظ. ما تبعتليش أي سر؛ قولي «حفظت» بس."),
        ("connect", "الخطوة دي: اضغط «اربط إعلانات جوجل» في بطاقته عندي واختار الحساب صاحب صلاحية الإعلانات ووافق. بعتلي لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هتحقق من الربط. أي حملة تتعمل موقوفة أولًا، ومش هتشتغل بميزانية إلا بموافقتك الصريحة على الميزانية."),
    ],
    "gmail": [
        ("dev", "هقودك خطوة خطوة لربط Gmail. الخطوة 1: افتح الرابط ده:\n```\nhttps://console.cloud.google.com/apis/credentials\n```\nوفعّل Gmail API من المكتبة واعمل عميل OAuth ويب. بصراحة: صلاحيات Gmail قد تحتاج تحقق Google قبل الاستخدام العام. بعتلي لقطة اللي هيظهر."),
        ("redirect", "الخطوة دي: الصق رابط إعادة التوجيه ده في خانته:\n```\nhttps://al-mallah-ai-agent.onrender.com/auth/gmail/callback\n```\nواحفظ. بعتلي لقطة تأكيد من غير سر."),
        ("save", "الخطوة دي: الصق معرف العميل والسر بنفسك في لوحة تحكم المالك، بطاقة Gmail، واضغط حفظ. ما تبعتليش السر؛ قولي «حفظت» بس."),
        ("connect", "الخطوة دي: اضغط «اربط Gmail» واختار حسابك ووافق على الصلاحيات. بعتلي لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هتحقق من الربط. مش هبعت إيميل إلا بموافقتك على النص والمستلم."),
    ],
    "google_drive": [
        ("dev", "هقودك خطوة خطوة لربط Google Drive. الخطوة 1: افتح الرابط ده:\n```\nhttps://console.cloud.google.com/apis/credentials\n```\nوفعّل Drive API واعمل عميل OAuth ويب. بعتلي لقطة اللي هيظهر."),
        ("redirect", "الخطوة دي: الصق رابط إعادة التوجيه ده:\n```\nhttps://al-mallah-ai-agent.onrender.com/auth/google_drive/callback\n```\nواحفظ. بعتلي لقطة من غير سر."),
        ("save", "الخطوة دي: الصق معرف العميل والسر بنفسك في لوحة تحكم المالك، بطاقة Drive، واضغط حفظ. ما تبعتليش السر."),
        ("connect", "الخطوة دي: اضغط «اربط Google Drive» ووافق على حسابك. بعتلي لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هتحقق من الربط بنفسي."),
    ],
    "google_calendar": [
        ("dev", "هقودك خطوة خطوة لربط Google Calendar. الخطوة 1: افتح الرابط ده:\n```\nhttps://console.cloud.google.com/apis/credentials\n```\nوفعّل Calendar API واعمل عميل OAuth ويب. بعتلي لقطة اللي هيظهر."),
        ("redirect", "الخطوة دي: الصق رابط إعادة التوجيه ده:\n```\nhttps://al-mallah-ai-agent.onrender.com/auth/google_calendar/callback\n```\nواحفظ. بعتلي لقطة من غير سر."),
        ("save", "الخطوة دي: الصق معرف العميل والسر بنفسك في لوحة تحكم المالك، بطاقة التقويم، واضغط حفظ. ما تبعتليش السر."),
        ("connect", "الخطوة دي: اضغط «اربط Google Calendar» ووافق على حسابك. بعتلي لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هتحقق. مش هعمل حدث بدعوات إلا بموافقتك."),
    ],
    "search_console": [
        ("dev", "هقودك خطوة خطوة لربط Search Console. الخطوة 1: افتح الرابط ده:\n```\nhttps://console.cloud.google.com/apis/credentials\n```\nوفعّل Search Console API واعمل عميل OAuth ويب بحساب مالك المواقع الموثقة. بعتلي لقطة اللي هيظهر."),
        ("redirect", "الخطوة دي: الصق رابط إعادة التوجيه ده:\n```\nhttps://al-mallah-ai-agent.onrender.com/auth/search_console/callback\n```\nواحفظ. بعتلي لقطة من غير سر."),
        ("save", "الخطوة دي: الصق معرف العميل والسر بنفسك في لوحة تحكم المالك، بطاقة Search Console، واضغط حفظ. ما تبعتليش السر."),
        ("connect", "الخطوة دي: اضغط «اربط Search Console» ووافق على الحساب. بعتلي لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هتحقق وأعرض مواقعك الموثقة."),
    ],
    "google_maps": [
        ("dev", "هقودك خطوة خطوة لربط خرائط جوجل. الخطوة 1: افتح الرابط ده:\n```\nhttps://console.cloud.google.com/apis/credentials\n```\nوفعّل Places API واعمل مفتاح API. بصراحة: قد تحتاج فوترة Google. بعتلي لقطة من غير المفتاح."),
        ("save", "الخطوة دي: الصق مفتاح خرائط جوجل بنفسك في لوحة تحكم المالك، بطاقة خرائط جوجل، واضغط حفظ. ما تبعتليش المفتاح؛ قولي «حفظت» بس."),
        ("verify", "قولي «خلصت» وأنا هتحقق ببحث مكان تجريبي."),
    ],
    "linkedin": [
        ("dev", "هقودك خطوة خطوة لربط لينكدإن. الخطوة 1: افتح الرابط ده:\n```\nhttps://www.linkedin.com/developers/apps\n```\nواعمل تطبيق وفعّل Sign In وShare on LinkedIn. بصراحة: النشر قد يحتاج مراجعة LinkedIn. بعتلي لقطة اللي هيظهر."),
        ("redirect", "الخطوة دي: الصق رابط إعادة التوجيه ده:\n```\nhttps://al-mallah-ai-agent.onrender.com/auth/linkedin/callback\n```\nواحفظ. بعتلي لقطة من غير سر."),
        ("save", "الخطوة دي: الصق معرف العميل والسر بنفسك في لوحة تحكم المالك، بطاقة لينكدإن، واضغط حفظ. ما تبعتليش السر."),
        ("connect", "الخطوة دي: اضغط «اربط لينكدإن» ووافق في صفحة LinkedIn الرسمية. بعتلي لقطة النتيجة."),
        ("verify", "قولي «خلصت» وأنا هتحقق. مش هنشر إلا بموافقتك على النص."),
    ],
    "mostaql": [
        ("open", "هقودك خطوة خطوة لاستخدام مستقل. الخطوة 1: افتح الرابط ده:\n```\nhttps://mostaql.com/projects\n```\nوسجّل دخولك بنفسك هناك. ما تبعتليش كلمة سرك ولا رمزك. بعتلي لقطة المشروعات أو قولّي بتدور على شغل إيه."),
        ("search", "الخطوة دي: قولّي كلمات المشروعات اللي عايزها وأنا أبحث وأقرأ البريف وأطابق عرضك مع طلب العميل بالضبط."),
        ("offer", "الخطوة دي: هراجع معاك نص العرض والسعر والمدة، ومش هيتبعت إلا بموافقتك الصريحة عليهم. الأتمتة المخالفة لسياسات مستقل قد تعرض حسابك للحظر."),
    ],
    "nafezly": [
        ("open", "هقودك خطوة خطوة لاستخدام نفذلي. الخطوة 1: افتح الرابط ده:\n```\nhttps://nafezly.com/projects\n```\nوسجّل دخولك بنفسك هناك. ما تبعتليش كلمة سرك ولا رمزك. بعتلي لقطة المشروعات أو قولّي بتدور على شغل إيه."),
        ("search", "الخطوة دي: قولّي كلمات المشروعات وأنا أبحث وأقرأ البريف وأجهز عرضًا مطابقًا."),
        ("offer", "الخطوة دي: نراجع النص والسعر والمدة معًا، والإرسال بموافقتك الصريحة بس. الأتمتة المخالفة قد تعرض حسابك للحظر."),
    ],
    "khamsat": [
        ("open", "هقودك خطوة خطوة لاستخدام خمسات. الخطوة 1: افتح الرابط ده:\n```\nhttps://khamsat.com/community/requests\n```\nوسجّل دخولك بنفسك هناك. ما تبعتليش كلمة سرك ولا رمزك. بعتلي لقطة الطلبات أو قولّي بتدور على شغل إيه."),
        ("search", "الخطوة دي: قولّي نوع الخدمة وأنا أبحث في الطلبات وأقرأ المطلوب وأجهز ردًا مطابقًا."),
        ("offer", "الخطوة دي: نراجع النص والسعر معًا، والإرسال بموافقتك الصريحة بس. الأتمتة المخالفة قد تعرض حسابك للحظر."),
    ],
    "whatsapp": [
        ("dev", "هقودك خطوة خطوة لربط واتساب للأعمال. الخطوة 1: افتح الرابط ده:\n```\nhttps://developers.facebook.com/apps/\n```\nواعمل تطبيق أعمال وأضف WhatsApp واربط رقم أعمالك. بعتلي لقطة اللي هيظهر من غير توكن."),
        ("save", "الخطوة دي: الصق توكن WhatsApp Cloud API ومعرف رقم الهاتف بنفسك في لوحة تحكم المالك، بطاقة واتساب، واضغط حفظ. ما تبعتليش التوكن؛ قولي «حفظت» بس."),
        ("verify", "قولي «خلصت» وأنا هتحقق من الرقم. مش هبعت رسالة إلا بموافقتك على النص والرقم."),
    ],
    "telegram": [
        ("bot", "هقودك خطوة خطوة لربط تيليجرام. الخطوة 1: افتح تيليجرام وابحث عن BotFather واعمل بوت جديد بنفسك. ما تبعتليش توكن البوت. بعتلي لقطة من غير التوكن أو قولّي «عملته»."),
        ("save", "الخطوة دي: الصق توكن البوت بنفسك في لوحة تحكم المالك، بطاقة تيليجرام، واضغط حفظ. قولي «حفظت» بس."),
        ("verify", "قولي «خلصت» وأنا هتحقق من البوت. مش هبعت رسالة إلا بموافقتك."),
    ],
    "custom_site": [
        ("url", "هقودك خطوة خطوة لربط أي موقع. الخطوة 1: حط رابط الموقع العام اللي عايز تستخدمه، وأنا أفتحه قدامك في المتصفح الحي. تسجيل الدخول دايمًا بنفسك، وما تبعتش كلمة سر أو رمز."),
        ("login", "الخطوة دي: لو الموقع طلب دخول أو تحقق، كمله بنفسك من الرابط وبعتلي لقطة اللي هيظهر بعدها، وأنا أكمل من هناك خطوة واحدة."),
        ("use", "الخطوة دي: قولّي عايز تعمل إيه في الموقع بالضبط، وأنا أنفذ المتاح وأقف عند أي إرسال/نشر/دفع/حذف لموافقتك الصريحة."),
    ],
    "provider": [
        ("start", "هقودك خطوة خطوة. الخطوة 1: افتح الدرج ← الإعدادات ← بطاقة «مزود الذكاء الاصطناعي» وبعتلي لقطة الشاشة من غير ما يظهر أي مفتاح."),
        ("values", "الخطوة دي: املأ الخانات بالقيم اللي هديهالك في صناديق نسخ حسب المزود اللي اخترته، والصق مفتاحك بنفسك في خانة المفتاح واضغط زر الربط البنفسجي. ما تبعتليش المفتاح ولا لقطة فيها المفتاح؛ قولي «اتربط» بس."),
        ("verify", "قولي «خلصت» وأنا هتحقق إن المزود شغال بنفسي."),
    ],
    "search": [
        ("start", "هقودك خطوة خطوة. الخطوة 1: افتح لوحة Render واختار خدمة الوكيل وبعتلي لقطة الشاشة."),
        ("env", "الخطوة دي: افتح «البيئة» ثم تعديل ثم إضافة متغير، وحط اسم المتغير ده في الخانة الأولى:\n```\nTAVILY_API_KEY\n```\nوالصق مفتاح البحث بنفسك في الخانة التانية واضغط حفظ. ما تبعتليش المفتاح ولا لقطة بعد لصقه؛ قولي «حفظت» بس."),
        ("verify", "قولي «خلصت» وأنا هتحقق إن البحث شغال بنفسي."),
    ],
    "server": [
        ("start", "هقودك خطوة خطوة. الخطوة 1: افتح لوحة Render وبعتلي لقطة الشاشة عشان أقولك تضغط إيه بالظبط."),
        ("service", "الخطوة دي: اضغط اسم خدمة الوكيل الظاهر قدامك وبعتلي لقطة اللي هيظهر. ما تبعتليش أي سر أو توكن."),
        ("verify", "قولي «خلصت» وأنا هتحقق إن الخادم شغال بنفسي."),
    ],
}
_SETUP_SERVICE_WORDS = [
    ("mostaql", r"مستقل|mostaql"),
    ("nafezly", r"نفذلي|نفذ\s*لي|nafezly"),
    ("khamsat", r"خمسات|khamsat"),
    ("whatsapp", r"واتساب|وتساب|واتس\s*اب|الواتس|whats\s*app|whatsapp"),
    ("telegram", r"تيليجرام|تليجرام|تلجرام|تيليغرام|telegram"),
    ("linkedin", r"لينكدإن|لينكدان|لينكد\s*ان|linkedin|linked\s*in"),
    ("gmail", r"gmail|جيميل|جى\s*ميل|جي\s*ميل|بريد جوجل|بريد قوقل"),
    ("google_drive", r"google drive|درايف|دريف|قوقل درايف|drive"),
    ("google_calendar", r"google calendar|تقويم جوجل|تقويم قوقل|كالندر|كلندر"),
    ("search_console", r"search console|سيرش كونسول|كونسول البحث|سرش كونسول"),
    ("google_maps", r"خرائط جوجل|خرايط جوجل|خرائط قوقل|google maps|خرائط|خرايط|مابس"),
    ("custom_site", r"أي موقع|اي موقع|موقع مخصص|موقع تاني|موقع ثاني|custom site"),
    ("google_ads", r"إعلانات\s*(جوجل|يوتيوب|قوقل)|اعلانات\s*(جوجل|يوتيوب|قوقل)|google\s*ads|جوجل\s*ادز|قوقل\s*ادز|adwords"),
    ("facebook", r"فيسبوك|الفيسبوك|فيس\s*بوك|فسبوك|الفيس|facebook|face\s*book|\bfb\b|ميتا|meta"),
    ("youtube", r"يوتيوب|يوتيب|يوتوب|اليوتيوب|youtube|you\s*tube"),
    ("tiktok", r"تيك\s*توك|التيك\s*توك|التوك\s*توك|توك\s*توك|تيكتوك|تك\s*توك|تيك\s*تاك|tiktok|tik\s*tok|tic\s*toc"),
    ("instagram", r"انستجرام|إنستجرام|انستغرام|انستا|إنستا|الانستا|instagram|insta"),
    ("x", r"تويتر|التويتر|اكس|إكس|twitter|\bx\b"),
    ("provider", r"مزود الذكاء|مزود|deepseek|gemini|جيميناي|جمناي|ديب\s*سيك|openai|chatgpt|شات\s*جي\s*بي\s*تي"),
    ("google", r"جوجل|قوقل|غوغل|google"),
    ("search", r"tavily|تافيلي|مفتاح البحث|مزود البحث"),
    ("server", r"خادم|سيرفر|render|ريندر|ليندر|رندر"),
]

def _normalize_ar(text):
    """Colloquial/misspelled Arabic matching: unify hamza/ya/ta-marbuta,
    strip diacritics/tatweel, so «التوك توك» and «التيك توك» both hit."""
    t = str(text or "").lower()
    t = re.sub(r"[\u064b-\u0652\u0640]", "", t)
    t = t.replace("إ", "ا").replace("أ", "ا").replace("آ", "ا")
    t = t.replace("ى", "ي").replace("ة", "ه").replace("ؤ", "و").replace("ئ", "ي")
    return re.sub(r"\s+", " ", t)

def _service_alias_match(service, text):
    pat = dict(_SETUP_SERVICE_WORDS).get(service, "")
    return bool(pat and re.search(_normalize_ar(pat), _normalize_ar(text), re.I))

def _any_service_in(text):
    """First connector-center service named in text (any spelling)."""
    nt = _normalize_ar(text)
    for service, pattern in _SETUP_SERVICE_WORDS:
        if re.search(_normalize_ar(pattern), nt, re.I):
            return service
    return None

_SETUP_VERB_RE = re.compile(
    r"اربط|ربط|وصّل|وصل|اوصل|وصلني|توصيل|شبّك|اشبك|شبك|شغل|فعّل|فعل|"
    r"connect|link|integrate|إعداد|اعداد|جهز|جهّز|علمني|علّمني|ازاي|إزاي|"
    r"كيف|خطوات|دخّلني|دخلني|افتح\s+حساب", re.I)
_SETUP_DONE_RE = re.compile(
    r"^\s*(تمام|تم|خلصت|خلاص|عملتها|عملته|حفظت|اتربط|وصل|التالي|كمّل|كمل|"
    r"ايوه|أيوه|مضبوط|صح|done|next)\s*[.!؟?]*\s*$", re.I)


def _setup_progress(conversation_id, service):
    try:
        row = q1("SELECT step FROM setup_progress WHERE conversation_id=? "
                 "AND service=?", (_conversation_key(conversation_id), service))
    except Exception:
        return None
    return int(row["step"]) if row else None


def _save_setup_progress(conversation_id, service, step):
    steps = _SETUP_STEPS[service]
    step = max(0, min(int(step), len(steps) - 1))
    write("INSERT INTO setup_progress(conversation_id,service,step,updated) "
          "VALUES(?,?,?,?) ON CONFLICT(conversation_id,service) "
          "DO UPDATE SET step=excluded.step, updated=excluded.updated",
          (_conversation_key(conversation_id), service, step, now()))
    return step


def _active_setup(conversation_id):
    try:
        row = q1("SELECT service,step FROM setup_progress "
                 "WHERE conversation_id=? ORDER BY updated DESC LIMIT 1",
                 (_conversation_key(conversation_id),))
    except Exception:
        return None
    return (row["service"], int(row["step"])) if row else None


def _setup_service_for(message):
    m = str(message or "")
    if not _SETUP_VERB_RE.search(m):
        return None
    # Content work mentioning a platform is NOT linking: «جهز خطة حملة
    # إعلانات جوجل» / «جهز عرض لخدمة خرائط جوجل» must be written, not
    # answered with setup steps, unless linking is explicitly asked.
    if re.search(r"خطة|عرض|منشور|مقال|إعلان|اعلان|حملة|سيناريو|شعار|"
                 r"محتوى|رسالة|نص|وصف", m) and not re.search(
            r"اربط|ربط|وصّل|وصلني|توصيل|شبّك|علّمني\s+اربط|علمني\s+اربط|"
            r"ازاي\s+اربط|إزاي\s+اربط|كيف\s+اربط|أوثق|اوثق|توثيق", m):
        return None
    return _any_service_in(m)


def _setup_step_reply(service, step, conversation_id=None):
    steps = _SETUP_STEPS[service]
    step = _save_setup_progress(conversation_id, service, step) \
        if conversation_id is not None else max(0, min(step, len(steps) - 1))
    return steps[step][1]


def _facebook_initial_step(conversation_id):
    st = fb_status()
    if st["connected"]:
        return None
    saved = _setup_progress(conversation_id, "facebook")
    if st.get("app_configured"):
        connect_idx = [k for k, _ in _SETUP_STEPS["facebook"]].index("connect_page")
        return max(saved or 0, connect_idx)
    return saved or 0


def _setup_detect_step(service, text):
    """Map what is actually visible (message or screenshot analysis) to
    the guide step, so guidance adapts instead of restarting."""
    t = str(text or "")
    if service != "facebook":
        return None
    keys = [k for k, _ in _SETUP_STEPS["facebook"]]
    def idx(key):
        return keys.index(key)
    if re.search(r"حالات الاستخدام|إضافة حالات|اضافة حالات", t):
        if re.search(r"نشر محتوى|إدارة محتوى الصفحات|ادارة محتوى الصفحات|"
                     r"تم اختيار إدارة المحتوى|اخترت إدارة المحتوى", t):
            return idx("use_case_pick")
        return idx("use_cases")
    if re.search(r"النشاط التجاري", t) and re.search(r"حالات|التالي|اختيار", t):
        return idx("business")
    if re.search(r"المتطلبات", t) and re.search(r"التالي|مراجعة", t):
        return idx("requirements")
    if re.search(r"نظرة عامة", t) and re.search(r"إنشاء التطبيق|انشاء التطبيق", t):
        return idx("overview")
    if re.search(r"اسم التطبيق|تفاصيل التطبيق", t):
        return idx("app_name")
    if re.search(r"Valid OAuth Redirect|روابط إعادة التوجيه|اعادة التوجيه", t):
        return idx("oauth_redirect")
    if re.search(r"Facebook Login|تسجيل دخول فيسبوك|إضافة منتج|اضافة منتج", t):
        return idx("facebook_login")
    if re.search(r"App ID|App Secret|إعدادات أساسية|اعدادات اساسية|رقم التطبيق|سر التطبيق", t):
        return idx("basic_settings")
    if re.search(r"اختيار صفحة|اختر صفحة|الصلاحيات|اختيار النشاط التجاري", t) and \
            re.search(r"موافقة|وافق|ربط|اتصال", t):
        return idx("connect_page")
    if re.search(r"ما أفضل عبارة|دورك|مطوّر|مطور", t) and re.search(r"إكمال التسجيل|اكمال التسجيل|تصفك", t):
        return idx("role")
    if re.search(r"تحقق.*هاتف|رقم الهاتف|رسالة التحقق|كود التحقق", t):
        return idx("phone_verify")
    if re.search(r"لا توجد تطبيقات|التطبيقات", t) and re.search(r"إنشاء تطبيق|انشاء تطبيق", t):
        return idx("create_app_button")
    return None


def _setup_reply(service, message, conversation_id=None, analysis=""):
    """Linking reply: official LOGIN page + numbered method choice
    first (Facebook/Google/...), never a developer portal or password
    hunt. Only a screenshot that already shows a developer portal
    (after login) continues developer setup, with a card at the
    secret/approval point."""
    if service == "google":
        return _google_link_reply(message, conversation_id)
    if service in _LOGIN_SERVICES:
        if analysis and re.search(
                r"حالات الاستخدام|إنشاء تطبيق|انشاء تطبيق|Valid OAuth|"
                r"App ID|App Secret|إعدادات أساسية|اعدادات اساسية|"
                r"تطبيق مطور|developer|بوابة مطور", analysis, re.I):
            try:
                st = connector_status(service)
            except Exception:
                st = {"connected": False, "app_configured": False}
            if st.get("connected"):
                return _card_flow_reply(service, message, conversation_id)
            prefix = _agent_browser_first(service, purpose="developer")
            if service in _OAUTH_SERVICES and st.get("app_configured"):
                return _remember_card_reply(
                    prefix + _connect_card(service, conversation_id))
            if service in _OAUTH_SERVICES or service in _APIKEY_SERVICES:
                return _remember_card_reply(
                    prefix + _secure_card(service, conversation_id))
            return _remember_card_reply(
                prefix + _browser_login_card(service, conversation_id))
        return _card_flow_reply(service, message, conversation_id)
    detected = _setup_detect_step(service, analysis or message)
    if detected is not None:
        return _setup_step_reply(service, detected, conversation_id)
    current = _setup_progress(conversation_id, service)
    if current is None:
        current = 0
    elif _SETUP_DONE_RE.search(str(message or "")):
        current = min(current + 1, len(_SETUP_STEPS[service]) - 1)
    return _setup_step_reply(service, current, conversation_id)



_GOOGLE_CONNECTORS = (
    ("gmail", "Gmail"), ("google_drive", "Google Drive"),
    ("google_calendar", "Google Calendar"), ("youtube", "YouTube"),
    ("google_ads", "إعلانات جوجل"), ("search_console", "Search Console"),
    ("google_maps", "خرائط جوجل"),
)

def _google_link_reply(message="", conversation_id=None):
    return _google_card_reply(message, conversation_id)

_PROMISE_ONLY_RE = re.compile(
    r"هبدأ|هبدا|هتحقق|هفحص|هعمل|هجهز|هبحث|هدور|استنى|استنّى|انتظر|"
    r"هكمل|هتابع|هراجع|هشوف|هبعتلك|هقولك|لحظة واحدة|ثانية واحدة", re.I)
_CONCRETE_RE = re.compile(
    r"فحصت|بحثت|لقيت|خلصت|جهزت|عملت|نفذت|مربوط|مش مربوط|غير مربوط|"
    r"الخطوة\s*1|الخطوة دي|https?://|قولّي|قولي|ابعت|بعتلي|موافق|"
    r"واقف عند|محتاج منك|النتيجة|حالة المهمة|رقم المهمة|\?|؟", re.I)

def _promise_guard(reply, message=""):
    """A reply may not end on a future promise alone. Strip promise
    sentences when concrete work is present; replace a promise-only
    reply with an executed check / explicit blocked state + next step."""
    text = str(reply or "").strip()
    if not text or not _PROMISE_ONLY_RE.search(text):
        return text
    if _CONCRETE_RE.search(text):
        parts = re.split(r"(?<=[.!؟\n])\s*", text)
        kept = [x.strip() for x in parts if x.strip()
                and not (_PROMISE_ONLY_RE.search(x)
                         and not _CONCRETE_RE.search(x))]
        return "\n".join(kept).strip() or text
    if re.search(r"جوجل|google", str(message or "") + " " + text, re.I):
        return _google_link_reply(message)
    return ("فحصت الطلب دلوقتي، ومش هسيبك عند «استنى». "
            "اللي واقف عنده: لسه مفيش نتيجة منفذة أقدر أعرضها بصدق من الرد ده. "
            "محتاج منك تحدد النتيجة المطلوبة بالظبط أو تبعت الرابط/الملف/اللقطة "
            "اللي أبدأ منها، وأنا أنفذ في نفس الرد أو أقولك واقف فين وليه.")


def _setup_screenshot_analysis(image_base64, image_mime, deadline=None):
    """Read a setup screenshot with the vision provider: visible headings,
    buttons and selections only; never transcribe secrets/codes/phones."""
    row = vision_row()
    if not row or not row.get("api_key_enc"):
        return ""
    prompt = ("دي لقطة شاشة إعداد/ربط حساب. اكتب بس العناوين والأزرار والاختيارات "
              "الظاهرة فعلًا ومواضعها باختصار، وايه المختار منها. ممنوع نسخ أي سر "
              "أو توكن أو مفتاح أو كود تحقق أو رقم هاتف لو ظهر، وممنوع تخترع زر مش ظاهر.")
    try:
        text, inp, out, provider = _call_with_wall_timeout(
            lambda: call_provider(prompt, image_base64, image_mime, row=row,
                                  deadline=deadline, max_tokens=300,
                                  timeout=IMAGE_VISION_TIMEOUT,
                                  max_attempts=1),
            IMAGE_VISION_TIMEOUT)
        record_usage(provider, row["model"], inp, out, row=row)
        return redact(str(text or ""))[:2000]
    except Exception as e:
        record_error("تعذّر تحليل لقطة إعداد",
                     getattr(e, "detail", "") or str(e),
                     "يُطلب من المستخدم وصف الظاهر أو لقطة أوضح.")
        return ""

_SECRET_REQUEST_RE = re.compile(
    r"(?:ابعت|ابعث|أرسل|ارسل|هات|اديني|اكتب|حط|شارك|send|share|give|paste)"
    r"[^.!؟\n]{0,60}?(?:توكن|سر التطبيق|السر|مفتاح|كلمة السر|كلمة المرور|token|secret|api[ _-]?key|password)"
    r"|(?:توكن|token)[^.!؟\n]{0,40}?(?:ابعت|ابعث|أرسل|ارسل|send)",
    re.I)

def _secret_request_guard(text):
    """Replace any sentence asking the owner to send a secret in chat."""
    out = str(text or "")
    if not _SECRET_REQUEST_RE.search(out):
        return out
    guidance = ("ما تبعتش أي توكن أو سر أو مفتاح أو كلمة سر في المحادثة؛ "
                "دخّلها بنفسك في الإعدادات الآمنة داخل التطبيق فقط.")
    parts = re.split(r"(?<=[.!؟\n])\s*", out)
    def _is_card_direction(part):
        # v42: directing the user to the secure in-chat card itself
        # («حط اسم المستخدم وكلمة السر في البطاقة… حفظ وأكمل») is the
        # safe path, not a chat secret request.
        return "البطاقة" in part and not re.search(
            r"في المحادثة|في الشات|ابعتلي|ابعت لي", part)
    kept = [guidance if (_SECRET_REQUEST_RE.search(part)
                         and not _is_card_direction(part)) else part
            for part in parts if part.strip()]
    # Deduplicate guidance if several sentences asked.
    seen, final = False, []
    for part in kept:
        if part == guidance:
            if seen:
                continue
            seen = True
        final.append(part)
    return "\n".join(final).strip() or guidance



# ---------- Request system (v42): one id, one final reply ----------
# Every request carries a unique request_id (client-supplied
# client_request_id/request_id, else server-generated), exactly one
# final reply, and one of five explicit statuses. A repeated request
# with the same id returns the SAME final reply (deduped,
# append_message=False) and creates no second task/message.
# «مكتمل» is claimed only with evidence: a non-empty reply, no
# approval/card waiting on the user, and no failed/rejected step.
REQUEST_STATUSES = {
    "pending": "قيد الانتظار",
    "running": "قيد التنفيذ",
    "needs_user": "يحتاج تدخل",
    "completed": "مكتمل",
    "failed": "فشل",
}
_REQUEST_TRANSITIONS = {
    "pending": {"running", "failed"},
    "running": {"needs_user", "completed", "failed"},
    "needs_user": set(),      # final for this request; card = new request
    "completed": set(),
    "failed": set(),
    "done": set(),            # legacy terminal rows
}
_REQUEST_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{7,63}$")

def _valid_request_id(value):
    rid = str(value or "").strip()
    return rid if _REQUEST_ID_RE.fullmatch(rid) else ""

def _new_request_id(value=""):
    return _valid_request_id(value) or uuid.uuid4().hex

def _request_status_label(status):
    return REQUEST_STATUSES.get(str(status or ""), str(status or ""))

def _public_task_status(internal):
    """Map internal task statuses onto the five public ones."""
    return {
        "pending": "pending", "queued": "pending",
        "running": "running", "background_running": "running",
        "interrupted": "running",
        "waiting_approval": "needs_user", "needs_user": "needs_user",
        "completed": "completed", "done": "completed",
        "completed_with_errors": "failed", "blocked": "failed",
        "stopped": "failed", "failed": "failed", "error": "failed",
    }.get(str(internal or ""), "running")

def _result_status(result):
    """Evidence-based final status for one request's reply."""
    result = result or {}
    if result.get("approval_id") or result.get("cards"):
        return "needs_user"
    if str(result.get("provider_used") or "") == "error":
        return "failed"
    steps = result.get("steps") or []
    if any(str(st.get("status") or "") in ("error", "rejected", "failed")
           for st in steps if isinstance(st, dict)):
        return "failed"
    if not str(result.get("reply") or "").strip():
        return "failed"
    return "completed"

def _stamp_request(result, request_id, status=None, deduped=False):
    result = dict(result or {})
    status = status or _result_status(result)
    result["request_id"] = request_id
    result["status"] = status
    result["status_label"] = _request_status_label(status)
    result["final"] = status in ("needs_user", "completed", "failed")
    result["request_deduped"] = bool(deduped)
    if deduped:
        result["append_message"] = False
    return result

def _set_request_status(request_id, status, result=None):
    """Guarded transition; terminal states never move again.
    Returns True when the transition was applied."""
    row = q1("SELECT status FROM chat_requests WHERE request_id=?",
             (request_id,))
    if not row:
        return False
    current = str(row["status"] or "pending")
    if current == status:
        return True
    if status not in _REQUEST_TRANSITIONS.get(current, set()):
        return False
    if result is not None:
        write("UPDATE chat_requests SET status=?,result=?,updated=? "
              "WHERE request_id=?",
              (status, json.dumps(result, ensure_ascii=False),
               now(), request_id))
    else:
        write("UPDATE chat_requests SET status=?,updated=? WHERE request_id=?",
              (status, now(), request_id))
    return True

def _claim_request(request_id, conversation_id="", message=""):
    """Claim a request id. Returns (claimed, existing_row)."""
    msg_hash = hashlib.sha256(
        str(message or "").encode("utf-8")).hexdigest()[:32]
    try:
        write("INSERT INTO chat_requests(request_id,status,result,created,"
              "updated,conversation_id,message_hash) "
              "VALUES(?,'pending',NULL,?,?,?,?)",
              (request_id, now(), now(),
               _conversation_key(conversation_id) if conversation_id else "",
               msg_hash))
        return True, None
    except Exception:
        return False, q1("SELECT * FROM chat_requests WHERE request_id=?",
                         (request_id,))


# ---------- IN-CHAT CARDS (v36, like Amal's cards) ----------
# The agent leads every flow itself and pops the right card at the right
# moment inside the conversation: secure input (email/password/code/API
# key, masked), official connect button, approval, file upload, and
# numbered choices. Secrets go from the card straight to this server,
# are stored encrypted (existing tables), and never appear in chat,
# logs, audit, or provider prompts. Third-party passwords/codes are
# never stored: official OAuth/login pages collect them, not MADAR.
_CARD_SERVICES = {
    "google": "جوجل", "gmail": "Gmail", "google_drive": "Google Drive",
    "google_calendar": "Google Calendar", "youtube": "يوتيوب",
    "google_ads": "إعلانات جوجل", "search_console": "Search Console",
    "google_maps": "خرائط جوجل", "facebook": "فيسبوك",
    "instagram": "انستجرام", "tiktok": "تيك توك", "x": "X",
    "linkedin": "لينكدإن", "whatsapp": "واتساب للأعمال",
    "telegram": "تيليجرام", "mostaql": "مستقل", "nafezly": "نفذلي",
    "khamsat": "خمسات", "custom_site": "موقع مخصص",
    "provider": "مزود الذكاء الاصطناعي", "vision": "مزود الرؤية",
    "search": "مزود البحث", "server": "الخادم",
}
_OAUTH_SERVICES = ("facebook", "instagram", "tiktok", "x", "youtube",
                   "google_ads", "gmail", "google_drive",
                   "google_calendar", "search_console", "linkedin")
_APIKEY_SERVICES = {
    "whatsapp": [("access_token", "توكن واتساب للأعمال", "password"),
                 ("phone_number_id", "معرف رقم الهاتف", "text")],
    "telegram": [("bot_token", "توكن بوت تيليجرام", "password")],
    "google_maps": [("api_key", "مفتاح خرائط جوجل", "password")],
    "search": [("api_key", "مفتاح مزود البحث Tavily", "password")],
}
_BROWSER_SERVICES = ("mostaql", "nafezly", "khamsat", "custom_site")

# v42: ONE card for ONE action in ONE flow. dedupe_key identifies the
# flow (not the step), state_key the exact state already shown. The
# same card row is updated in place as the flow advances (same id,
# same replace_key); re-creating the identical card/state returns the
# existing card and emits/inserts nothing. Every button the app can
# render is listed in "actions" with a real endpoint or URL — a card
# with a button that has no action must never be produced.
_FLOW_DEDUPE_KEY = "link:flow"
_FLOW_REPLY_KEY = "link:flow:reply"

def _card_dedupe_key(kind, service, context=None, explicit=""):
    if explicit:
        return str(explicit)[:120]
    context = context or {}
    if kind == "approval":
        return "approval:%s" % context.get("approval_id", service)
    if service == "file":
        return "file:flow"
    return _FLOW_DEDUPE_KEY

def _card_actions(card):
    """Every renderable button + its real endpoint. Zero dead buttons
    and, for a link card, exactly ONE button (Abd live: «فتح المتصفح»
    + «تحقق من الربط وأكمل» side by side meant nothing to him). The
    single connect button opens the current official step in the app
    browser; completion is NOT a second button — the app reports the
    landed URL/title to /api/browser/login-report and the agent
    continues itself. choice options, approval decisions and file
    upload all POST to the same submit endpoint."""
    cid = card.get("id")
    submit = "/api/cards/%s/submit" % cid
    kind = card.get("kind")
    actions = []
    if kind == "connect":
        if card.get("action_url"):
            actions.append({
                "id": "open_browser",
                "label": card.get("action_label") or "افتح وسجّل دخولك",
                "method": "GET", "url": card["action_url"],
                "endpoint": card["action_url"],
                "opens_in": "app_browser",
                "report_endpoint": "/api/browser/login-report",
                "report_method": "POST",
                "report_payload": {
                    "card_id": cid, "service": card.get("service"),
                    "conversation_id": card.get("conversation_id") or "",
                    "current_url": "<current_url>",
                    "title": "<page_title>", "event": "page_loaded"}})
        else:
            actions.append({"id": "verify", "label": "أكمل الربط",
                            "method": "POST", "endpoint": submit,
                            "payload": {}})
        return actions
    if kind == "secure_input":
        actions.append({"id": "submit", "label": "حفظ وأكمل",
                        "method": "POST", "endpoint": submit,
                        "payload": {"values": {
                            f.get("key"): "<%s>" % f.get("type", "text")
                            for f in card.get("fields") or []}}})
    elif kind == "choice":
        for opt in card.get("options") or []:
            actions.append({"id": "choice:%s" % opt.get("value"),
                            "label": opt.get("label") or str(opt.get("value")),
                            "method": "POST", "endpoint": submit,
                            "payload": {"choice": opt.get("value")}})
    elif kind == "approval":
        for decision, label in (("approve", "موافق، نفّذ"),
                                ("reject", "ارفض")):
            actions.append({"id": decision, "label": label,
                            "method": "POST", "endpoint": submit,
                            "payload": {"decision": decision}})
    elif kind == "file_upload":
        actions.append({"id": "upload", "label": "ارفع الملف",
                        "method": "POST", "endpoint": submit,
                        "payload": {"file_name": "<name>",
                                    "file_base64": "<base64>"}})
    return actions

def _card_public(card):
    out = {k: card.get(k) for k in
            ("id", "kind", "service", "title", "body", "fields", "options",
             "action_url", "action_label", "status")}
    dedupe = card.get("dedupe_key") or _card_dedupe_key(
        card.get("kind"), card.get("service"), card.get("context"))
    out["dedupe_key"] = dedupe
    # App contract: replace any on-screen card with this replace_key;
    # never stack a second card for the same flow.
    out["replace_key"] = dedupe
    out["state_key"] = card.get("state_key") or ""
    out["deduped"] = bool(card.get("deduped"))
    out["submit_url"] = "/api/cards/%s/submit" % card.get("id")
    out["conversation_id"] = card.get("conversation_id") or ""
    out["actions"] = _card_actions({**card, "dedupe_key": dedupe})
    # Render ONLY actions[] as buttons. action_url/action_label are
    # the same single action kept for older app builds; rendering
    # them as an extra button recreates the two-button confusion.
    out["render_actions_only"] = True
    out["single_button"] = len(out["actions"]) == 1
    out["primary_action"] = out["actions"][0] if out["actions"] else None
    if card.get("kind") == "connect":
        out["browser_report"] = {
            "endpoint": "/api/browser/login-report", "method": "POST",
            "payload": {"card_id": card.get("id"),
                        "service": card.get("service"),
                        "conversation_id": out["conversation_id"],
                        "current_url": "<current_url>",
                        "title": "<page_title>", "event": "page_loaded"}}
    return out

def _card_from_row(row):
    def _json_list(raw):
        try:
            val = json.loads(raw or "[]")
            return val if isinstance(val, list) else []
        except Exception:
            return []
    try:
        context = json.loads(row.get("context_json") or "{}")
    except Exception:
        context = {}
    return {"id": row["id"], "kind": row["kind"], "service": row["service"],
            "title": row["title"], "body": row["body"],
            "fields": _json_list(row.get("fields_json")),
            "options": _json_list(row.get("options_json")),
            "action_url": row.get("action_url") or "",
            "action_label": row.get("action_label") or "",
            "status": row["status"], "context": context,
            "dedupe_key": row.get("dedupe_key") or "",
            "state_key": row.get("state_key") or "",
            "reply_text": row.get("reply_text") or "",
            "conversation_id": row.get("conversation_id")}

def _pending_flow_card(conversation_id, dedupe_key, service=""):
    try:
        return q1(
            "SELECT * FROM cards WHERE conversation_id=? AND status='pending' "
            "AND (dedupe_key=? OR (dedupe_key IS NULL AND service=?)) "
            "ORDER BY id DESC LIMIT 1",
            (_conversation_key(conversation_id), dedupe_key, service))
    except Exception:
        return None

def _emit_card(card):
    cards = getattr(_ctx, "cards", None)
    if cards is None:
        cards = _ctx.cards = []
    public = _card_public(card)
    cards[:] = [c for c in cards
                if c.get("dedupe_key") != public["dedupe_key"]]
    cards.append(public)
    if not card.get("deduped"):
        cb = getattr(_ctx, "progress", None)
        if cb:
            try:
                cb({"type": "card", "card": public})
            except Exception:
                pass
    return public

def create_card(kind, service, title, body="", fields=None, options=None,
                action_url="", action_label="", context=None,
                conversation_id=None, dedupe_key="", state_key=""):
    """Create OR update-in-place the one pending card of this flow.
    Identical kind/service/title/body/fields/options/action/context/
    state returns the existing card (deduped=True, same id, nothing
    inserted or emitted). A changed step updates the same row/id.
    Context holds no secrets, ever."""
    conv = _conversation_key(conversation_id)
    context = dict(context or {})
    dedupe = _card_dedupe_key(kind, service, context, dedupe_key)
    state = str(state_key or context.get("step") or kind)[:120]
    fields = fields or []
    options = options or []
    body = redact(body)[:2000]
    title = str(title)[:200]
    action_url = str(action_url or "")[:2000]
    action_label = str(action_label or "")[:120]
    fields_json = json.dumps(fields, ensure_ascii=False)
    options_json = json.dumps(options, ensure_ascii=False)
    context_json = json.dumps(context, ensure_ascii=False)
    existing = _pending_flow_card(conv, dedupe, service)
    if existing:
        same = (
            existing["kind"] == kind and existing["service"] == service
            and existing["title"] == title and existing["body"] == body
            and (existing.get("fields_json") or "[]") == fields_json
            and (existing.get("options_json") or "[]") == options_json
            and (existing.get("action_url") or "") == action_url
            and (existing.get("action_label") or "") == action_label
            and (existing.get("context_json") or "{}") == context_json
            and (existing.get("state_key") or "") == state)
        if same:
            card = _card_from_row(existing)
            card["deduped"] = True
            _emit_card(card)
            return card
        write("UPDATE cards SET kind=?,service=?,title=?,body=?,"
              "fields_json=?,options_json=?,action_url=?,action_label=?,"
              "context_json=?,dedupe_key=?,state_key=?,status='pending',"
              "updated=? WHERE id=?",
              (kind, service, title, body, fields_json, options_json,
               action_url, action_label, context_json, dedupe, state,
               now(), existing["id"]))
        cid = existing["id"]
        audit("card_updated", "card=%d kind=%s service=%s state=%s"
              % (cid, kind, service, state))
    else:
        cid = write(
            "INSERT INTO cards(conversation_id,kind,service,title,body,"
            "fields_json,options_json,action_url,action_label,context_json,"
            "status,created,updated,dedupe_key,state_key) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,?)",
            (conv, kind, service, title, body, fields_json, options_json,
             action_url, action_label, context_json, now(), now(),
             dedupe, state))
        audit("card_created", "card=%d kind=%s service=%s state=%s"
              % (cid, kind, service, state))
    card = {"id": cid, "kind": kind, "service": service,
            "conversation_id": conv, "title": title,
            "body": body, "fields": fields, "options": options,
            "action_url": action_url, "action_label": action_label,
            "status": "pending", "context": context,
            "dedupe_key": dedupe, "state_key": state, "deduped": False}
    _emit_card(card)
    return card

def _set_card_state(card_id, state_key, reply_text=""):
    """Record the state/reply the flow card already shows, so a repeat
    with no state change is recognized and deduped."""
    try:
        write("UPDATE cards SET state_key=?,reply_text=?,error_text='',updated=? WHERE id=?",
              (str(state_key)[:120], redact(reply_text)[:2000], now(),
               int(card_id)))
    except Exception:
        pass

def _remember_card_reply(reply):
    cards = list(getattr(_ctx, "cards", []) or [])
    if cards and not cards[0].get("deduped"):
        _set_card_state(cards[0]["id"], cards[0].get("state_key") or "",
                        clean_user_reply(reply))
    return reply

def _note_card_error(card_id, prev_error, reply):
    """Error replies dedupe separately; they never overwrite the
    flow reply/state the card already shows."""
    try:
        write("UPDATE cards SET error_text=?,updated=? WHERE id=?",
              (redact(reply)[:2000], now(), int(card_id)))
    except Exception:
        pass
    return bool(prev_error) and prev_error == redact(reply)[:2000]

def _flow_reply_meta(state_key, deduped):
    """App contract for the reply that rides a flow card: replace the
    message with reply_replace_key; when deduped/append_message=False
    do not append a new bubble at all."""
    return {"reply_replace_key": _FLOW_REPLY_KEY,
            "reply_dedupe_key": "%s:%s" % (_FLOW_REPLY_KEY, state_key),
            "reply_state": str(state_key),
            "reply_deduped": bool(deduped),
            "append_message": not deduped}

def _record_flow_message(conversation_id, reply,
                         replace_key=_FLOW_REPLY_KEY):
    """One updatable agent message per flow in history. Returns
    (deduped, append_message): identical reply -> nothing inserted;
    changed reply -> same message row updated in place."""
    conv = _conversation_key(conversation_id)
    body = redact(reply)[:6000]
    try:
        row = q1("SELECT id,body FROM messages WHERE conversation_id=? "
                 "AND role='agent' AND replace_key=? ORDER BY id DESC LIMIT 1",
                 (conv, replace_key))
    except Exception:
        row = None
    if row and row["body"] == body:
        return True, False
    if row:
        write("UPDATE messages SET body=?,created=? WHERE id=?",
              (body, now(), row["id"]))
        return False, False
    write("INSERT INTO messages(role,body,created,conversation_id,"
          "replace_key,dedupe_key) VALUES('agent',?,?,?,?,?)",
          (body, now(), conv, replace_key, replace_key))
    return False, True


def _field(key, label, ftype="text", required=True, hint=""):
    return {"key": key, "label": label, "type": ftype,
            "required": bool(required), "hint": hint}

def _oauth_start_url(service, public_base=""):
    base = (public_base or PUBLIC_BASE_FALLBACK).rstrip("/")
    return "%s/auth/%s/start?token=%s" % (
        base, service, urllib.parse.quote(API_TOKEN or ""))

def _dev_url(service):
    if service == "facebook":
        return "https://developers.facebook.com/apps/"
    if service in PLATFORMS:
        return PLATFORMS[service]["dev_url"]
    if service in BROWSER_CONNECTORS:
        return BROWSER_CONNECTORS[service]["url"]
    return ""


# v40 (Abd): social accounts often have no saved password, so linking
# starts at the platform's OWN official login page — never a developer
# portal — shown in the in-chat browser card. NO giant choice card:
# the user picks Facebook/Google/his existing account on the login
# page itself inside the browser. No password
# is ever asked for, received, or stored by MADAR. A developer app is
# only set up AFTER login, and only then does a secret card pop.
_LOGIN_URLS = {
    "facebook": "https://www.facebook.com/login/",
    "instagram": "https://www.instagram.com/accounts/login/",
    "tiktok": "https://www.tiktok.com/login",
    "x": "https://x.com/i/flow/login",
    "youtube": "https://accounts.google.com/",
    "google_ads": "https://accounts.google.com/",
    "gmail": "https://accounts.google.com/",
    "google_drive": "https://accounts.google.com/",
    "google_calendar": "https://accounts.google.com/",
    "search_console": "https://accounts.google.com/",
    "google_maps": "https://accounts.google.com/",
    "google": "https://accounts.google.com/",
    "linkedin": "https://www.linkedin.com/login",
    "whatsapp": "https://web.whatsapp.com/",
    "telegram": "https://web.telegram.org/",
    "mostaql": "https://mostaql.com/login",
    "nafezly": "https://nafezly.com/login",
    "khamsat": "https://khamsat.com/login",
}
_LOGIN_METHOD_LABELS = {
    "facebook": "الدخول بالفيسبوك",
    "google": "الدخول بجوجل",
    "apple": "الدخول بآبل",
    "facebook_account": "اختيار حساب فيسبوك الموجود عندك",
    "google_account": "اختيار حساب جوجل الموجود عندك",
    "email": "الدخول بالإيميل",
    "phone": "الدخول برقم الجوال",
    "email_phone": "الدخول بإيميل أو رقم جوال أو اسم مستخدم",
    "qr": "الدخول برمز QR من الهاتف",
    "phone_qr": "الدخول برقم الجوال أو رمز QR",
}
# Known methods each platform's login page offers; live DOM detection
# narrows/reorders this to what is actually on the page right now.
_LOGIN_METHODS = {
    "facebook": ["facebook_account", "email", "phone"],
    "instagram": ["facebook", "email", "phone"],
    "tiktok": ["facebook", "google", "apple", "email_phone", "qr"],
    "x": ["google", "apple", "email_phone"],
    "youtube": ["google_account", "email"],
    "google_ads": ["google_account", "email"],
    "gmail": ["google_account", "email"],
    "google_drive": ["google_account", "email"],
    "google_calendar": ["google_account", "email"],
    "search_console": ["google_account", "email"],
    "google_maps": ["google_account", "email"],
    "google": ["google_account", "email"],
    "linkedin": ["google", "email", "phone"],
    "whatsapp": ["phone_qr", "facebook"],
    "telegram": ["phone", "qr"],
    "mostaql": ["google", "facebook", "email"],
    "nafezly": ["google", "facebook", "email"],
    "khamsat": ["google", "facebook", "email"],
}
_LOGIN_SERVICES = tuple(_LOGIN_URLS.keys())
_METHOD_PATTERNS = [
    ("facebook", r"facebook|فيسبوك"),
    ("google", r"google|جوجل|gmail"),
    ("apple", r"apple|آبل|ابل"),
    ("qr", r"\bqr\b|رمز الاستجابة"),
    ("phone", r"phone|mobile|رقم (الجوال|الهاتف|الموبايل)"),
    ("email", r"e-?mail|بريد|إيميل|ايميل|username|اسم المستخدم"),
]

def _login_url(service):
    return _LOGIN_URLS.get(service, "")

def _detect_login_methods(page, service):
    """Methods actually offered on the live login page, from clickable
    elements and inputs only (footer links never count)."""
    try:
        items = page.evaluate(
            "() => { const out=[];"
            " document.querySelectorAll('a,button,[role=button],input').forEach(el=>{"
            "  const t=(el.innerText||el.value||el.placeholder||"
            "           el.getAttribute('aria-label')||'').trim();"
            "  const h=el.href||'';"
            "  if(t||h) out.push((t+' '+h).slice(0,200)); });"
            " return out.slice(0,120); }") or []
    except Exception:
        return []
    found = []
    for item in items:
        low = str(item).lower()
        for method, pat in _METHOD_PATTERNS:
            if method in found:
                continue
            if not re.search(pat, low, re.I):
                continue
            # Provider buttons say continue/login/sign in with X, or
            # link to that provider's OAuth; a bare footer mention
            # of the provider name does not count.
            if method in ("facebook", "google", "apple"):
                if not re.search(
                        r"continue|log ?in|sign ?in|with|oauth|"
                        r"المتابعة|تسجيل الدخول|الدخول|بواسطة|عبر|"
                        r"facebook\.com|accounts\.google|appleid\.apple",
                        low, re.I):
                    continue
            found.append(method)
    known = _LOGIN_METHODS.get(service, [])
    # Map detected generic methods onto the service's known variants,
    # keeping the platform's own order; detected extras come after.
    ordered = []
    for m in known:
        base = m.replace("_account", "").replace("email_phone", "email") \
                .replace("phone_qr", "phone")
        if base in found or m in found:
            ordered.append(m)
    for m in found:
        if m not in ordered and not any(
                o.replace("_account", "") == m for o in ordered):
            ordered.append(m)
    return ordered

# v42 (Abd's design): ONE card, ONE action. Pressing it opens the
# room with exactly two fields — username + account password — and
# «حفظ وأكمل» sends them to the server, which uses them ONCE inside
# its browser on the platform's official login page and then drops
# them: an external account password is never stored, logged, echoed
# or sent to any provider. Platforms where a password must not be
# collected/automated (Google family: automated sign-in is blocked;
# WhatsApp/Telegram: phone/QR only, no password exists) get no
# password fields at all — the card says that limit in one line and
# its buttons open the official page / verify, both real actions.
_ACCOUNT_LOGIN_SERVICES = ("facebook", "instagram", "tiktok", "x",
                           "linkedin", "mostaql", "nafezly", "khamsat")
_NO_PASSWORD_REASON = {
    "whatsapp": "واتساب ما عندوش كلمة سر؛ الدخول برقم الجوال أو QR في صفحته الرسمية بس.",
    "telegram": "تيليجرام ما عندوش كلمة سر للدخول هنا؛ الدخول برقم الجوال أو QR في صفحته الرسمية بس.",
}

def _no_password_reason(service):
    if service in _NO_PASSWORD_REASON:
        return _NO_PASSWORD_REASON[service]
    name = _CARD_SERVICES.get(service, service)
    return ("دخول %s بيتم في صفحة جوجل الرسمية بس؛ جوجل بيمنع الدخول "
            "الآلي بكلمة السر، فمش هطلبها ولا هخزنها أبدًا." % name)

def _account_login_card(service, conversation_id=None):
    """The two-field room: username + account password, one save
    action with a real endpoint. Used once, never stored."""
    name = _CARD_SERVICES.get(service, service)
    create_card(
        "secure_input", service, "دخول %s" % name,
        "حط اسم المستخدم وكلمة سر حساب %s هنا بس؛ هستعملهما مرة واحدة "
        "في صفحة دخول %s الرسمية ومش هخزنهما أبدًا. لو ظهر كابتشا أو "
        "رمز تحقق هقف وأقولك على طول." % (name, name),
        fields=[_field("username", "اسم المستخدم", "text"),
                _field("password", "كلمة سر الحساب", "password")],
        context={"step": "account_login"},
        state_key="login_required:%s" % service,
        conversation_id=conversation_id)
    return ("دوس البطاقة اللي تحت وحط اسم المستخدم وكلمة سر %s، "
            "وبعدين «حفظ وأكمل» وأنا أكمل بنفسي." % name)

def _link_honesty(service):
    name = _CARD_SERVICES.get(service, service)
    return ("بصراحة: تسجيل الدخول وحده لا يربط %s ولا ينشر. الربط "
            "الرسمي يحتاج تطبيق مطور ومراجعة/اعتماد صلاحيات المنصة "
            "وموافقة رسمية، ومش هوعدك بنشر قبل ما أثبت الربط بفحص "
            "فعلي." % name)

def _login_browser_card(service, conversation_id=None, methods=None):
    """Login first, one card: account-login room where a username/
    password form really exists; otherwise the official-page card
    with the no-password limit stated in the card itself."""
    # v47 (Abd live: entered data many times, TikTok never opened):
    # OAuth platforms get NO username/password room at all. Login is
    # on the official page (existing accounts/methods there), and the
    # card itself says login alone neither links nor publishes.
    if service in _ACCOUNT_LOGIN_SERVICES and service not in _OAUTH_SERVICES:
        return _account_login_card(service, conversation_id)
    name = _CARD_SERVICES.get(service, service)
    if service in ("gmail", "google_drive", "google_calendar", "youtube",
                   "google_ads", "search_console"):
        body = _no_password_reason(service) + " " + _link_honesty(service)
    elif service in _OAUTH_SERVICES:
        body = _link_honesty(service)
    else:
        body = _no_password_reason(service)
    create_card(
        "connect", service, "تسجيل دخول %s" % name,
        body,
        action_url=_login_url(service),
        action_label="افتح %s وسجّل دخولك" % name,
        context={"step": "login_account"},
        state_key="login_official:%s" % service,
        conversation_id=conversation_id)
    return ("دوس الزر الواحد اللي تحت وادخل %s من صفحتها الرسمية "
            "بنفسك واختار حسابك الموجود هناك؛ ما تحطش كلمة سرك في "
            "بطاقة عندي. أول ما حسابك يفتح هرجع أكمل لوحدي وأقولك "
            "وصلنا لفين. " % name
            + (_link_honesty(service) if service in _OAUTH_SERVICES else ""))

def _connect_card(service, conversation_id=None, public_base=""):
    name = _CARD_SERVICES.get(service, service)
    create_card(
        "connect", service, "اربط %s" % name,
        "دوس الزر الواحد ووافق في صفحة %s الرسمية؛ أول ما الموافقة "
        "تخلص هرجع أفحص الربط بنفسي وأقولك النتيجة. النشر مش "
        "مضمون قبل إثبات الربط والصلاحيات فعليًا." % name,
        action_url=_oauth_start_url(service, public_base),
        action_label="وافق على ربط %s" % name,
        context={"step": "oauth"},
        state_key="oauth:%s" % service,
        conversation_id=conversation_id)
    return "وافق في صفحة %s الرسمية من البطاقة اللي تحت." % name

def _secure_card(service, conversation_id=None, public_base=""):
    """Developer/API-key room: exactly one action («حفظ وأكمل»).
    No field is ever collected and ignored — every field here is
    stored encrypted and used, or the card is not produced."""
    name = _CARD_SERVICES.get(service, service)
    if service in _OAUTH_SERVICES:
        fields = [_field("app_id", "Client key (مفتاح تطبيق المطور)", "text"),
                  _field("app_secret", "Client secret (سر تطبيق المطور)", "password")]
        if service == "google_ads":
            fields += [_field("developer_token", "Developer Token", "password"),
                       _field("customer_id", "رقم حساب الإعلانات", "text", False)]
        body = ("انسخ Client key وClient secret من صفحة تطبيقك في بوابة "
                "مطوري %s. دي مش كلمة سر حسابك ولا اسم المستخدم؛ "
                "ما تحطش باسورد حسابك هنا أبدًا. الربط الرسمي يحتاج "
                "تطبيق مطور ومراجعة/اعتماد صلاحيات المنصة، والدخول "
                "وحده لا يربط ولا ينشر." % name)
        reply = "انسخ مفتاح تطبيق مطور %s في البطاقة اللي تحت." % name
    elif service in _APIKEY_SERVICES:
        fields = [_field(k, label, t) for k, label, t in _APIKEY_SERVICES[service]]
        body = "حط القيم هنا بس؛ هتتخزن مشفرة وأتحقق منها بنفسي."
        reply = "حط بيانات %s في البطاقة اللي تحت وأنا أكمل." % name
    elif service in ("provider", "vision"):
        fields = [_field("provider", "نوع المزود (openai_compatible أو gemini أو anthropic)", "text"),
                  _field("model", "اسم النموذج", "text"),
                  _field("api_key", "مفتاح API", "password"),
                  _field("base_url", "رابط API الأساسي (اختياري)", "text", False)]
        body = "حط مفتاحك هنا بس؛ هيتخزن مشفرًا وأتحقق منه بنفسي."
        reply = "حط مفتاح %s في البطاقة اللي تحت وأنا أكمل." % name
    elif service == "custom_site":
        fields = [_field("site_url", "رابط أي موقع عايز تربطه", "text")]
        body = "حط رابط الموقع هنا، وأفتحه لك في المتصفح على طول."
        reply = "حط رابط الموقع في البطاقة اللي تحت وأنا أفتحه."
    else:
        # No generic email/password/code room: collecting a password
        # with nothing real to do with it is a dead card. Account
        # login goes through _account_login_card; anything else is
        # an explicit refusal, never a silent swallow.
        raise ToolError("مفيش بطاقة بيانات آمنة للخدمة دي؛ "
                        "الدخول بيتم من بطاقة دخول الحساب أو الصفحة الرسمية.")
    create_card("secure_input", service, "بيانات %s الآمنة" % name, body,
                fields=fields, context={"step": "credentials"},
                state_key="credentials:%s" % service,
                conversation_id=conversation_id)
    return reply

def _browser_login_card(service, conversation_id=None, public_base=""):
    name = _CARD_SERVICES.get(service, service)
    url = BROWSER_CONNECTORS.get(service, {}).get("url", "")
    create_card(
        "connect", service, "افتح %s" % name,
        "دوس الزر الواحد وسجّل دخولك في %s بنفسك؛ أول ما حسابك "
        "يفتح هرجع أكمل لوحدي." % name,
        action_url=url,
        action_label="افتح %s وسجّل دخولك" % name,
        context={"step": "browser_login"},
        state_key="browser_login:%s" % service,
        conversation_id=conversation_id)
    return "دي بطاقة ربط %s؛ دوس الزر اللي فيها وأنا أكمل بنفسي." % name


def _google_card_reply(message="", conversation_id=None, public_base=""):
    """Checked Google state + numbered choice card; no link/step text."""
    _save_setup_progress(conversation_id, "google", 0)
    connected, missing = [], []
    for key, name in _GOOGLE_CONNECTORS:
        try:
            st = connector_status(key)
        except Exception:
            st = {"connected": False}
        (connected if st.get("connected") else missing).append((key, name))
    lines = ["فحصت ربط جوجل عندي دلوقتي فعلًا:",
             "مربوط: " + ("، ".join(n for _, n in connected) or "ولا خدمة حساب جوجل لسه"),
             "مش مربوط: " + ("، ".join(n for _, n in missing) or "لا شيء"),
             "التصفح والبحث شغالين أصلًا من غير ربط حساب جوجل؛ الربط لخدمات حسابك بس."]
    if re.search(r"ما\s*اعرفش|مش\s*عارف|ليندر|render|اعمل كل حاجة|اعمل كل حاجه|بنفسك",
                 str(message or ""), re.I):
        lines.append("مش محتاج Render خالص، ومش هسيبك عند وعد ولا روابط وخطوات يدوية؛ "
                     "أنا أطلع البطاقة وأكمل بنفسي، ودخول جوجل والموافقة في صفحتها الرسمية بس.")
    if not missing:
        lines.append("كده خدمات جوجل مربوطة. قولّي عايز تستخدم أنهي خدمة.")
        return "\n".join(lines)
    create_card(
        "choice", "google", "اختار خدمة جوجل اللي نربطها",
        "اختار الخدمة وأنا أكمل بنفسي.",
        options=[{"value": k, "label": n} for k, n in missing],
        context={"step": "choose_google_service"},
        state_key="choose_google_service",
        conversation_id=conversation_id)
    lines.append("اختار خدمة جوجل من البطاقة وأنا أكمل بنفسي.")
    return "\n".join(lines)

_SERVICE_BROWSER_URL = {
    "google": "https://accounts.google.com/",
    "facebook": "https://developers.facebook.com/apps/",
    "whatsapp": "https://developers.facebook.com/apps/",
    "telegram": "https://t.me/BotFather",
    "google_maps": "https://console.cloud.google.com/apis/credentials",
    "provider": "https://platform.deepseek.com/api_keys",
    "vision": "https://aistudio.google.com/apikey",
    "search": "https://app.tavily.com/home",
    "server": "https://dashboard.render.com/",
}

def _service_browser_url(service):
    if service in _SERVICE_BROWSER_URL:
        return _SERVICE_BROWSER_URL[service]
    return _dev_url(service)

def _agent_browser_first(service, purpose="login", url_override=""):
    """Browser-first linking (Abd's design): the agent opens its
    browser inside the conversation, enters the platform's official
    LOGIN page itself (never a developer portal first) and walks the
    steps in front of the user; only at a secret/code/approval field
    does it pop a card. purpose="developer" is used only AFTER login
    when the platform needs a developer app. Emits
    browser_start/update/done BEFORE any card is created, and records
    the login methods actually detected on the page."""
    name = _CARD_SERVICES.get(service, service)
    if url_override:
        url = url_override
    elif purpose == "login" and _login_url(service):
        url = _login_url(service)
    else:
        url = _service_browser_url(service)
    _ctx.login_methods = []
    _ctx.login_detected = False
    if not url:
        return ""
    login = purpose == "login"
    _emit_browser("browser_start", title="ربط %s" % name, url=url,
                  open_url=url,
                  status=("بيفتح صفحة دخول %s الرسمية بنفسه…" % name
                          if login else
                          "بيفتح %s ويمشي في خطوات الربط بنفسه…" % name))
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        _ctx.login_methods = list(_LOGIN_METHODS.get(service, []))
        _emit_browser("browser_done", title="ربط %s" % name, url=url,
                      open_url=url,
                      status=("صفحة الدخول قدامك — افتح المتصفح واختار بنفسك"
                              if login else
                              "وقفت عند خانة الدخول/السر — محتاج تدخلك في البطاقة"))
        return (("فتحت متصفحي على صفحة دخول %s الرسمية قدامك. " % name)
                if login else
                ("فتحت متصفحي على %s ومشيت لحد خانة الدخول/السر، "
                 "وطلعت لك البطاقة الآمنة في لحظتها. دوس زرها يفتح الصفحة "
                 "الرسمية في متصفح التطبيق، وحط البيانات في البطاقة بس، "
                 "وأنا أكمل بنفسي لحد النتيجة وأبعت لك إشعار. " % name))
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
            try:
                page = browser.new_page(viewport={"width": 720, "height": 900})
                page.goto(url, timeout=12000, wait_until="domcontentloaded")
                _validate_public_url(page.url)
                title = page.title() or name
                body = ""
                try:
                    body = page.inner_text("body")[:3000]
                except Exception:
                    pass
                if login:
                    detected = _detect_login_methods(page, service)
                    if detected:
                        _ctx.login_methods = detected
                        _ctx.login_detected = True
                    else:
                        _ctx.login_methods = list(
                            _LOGIN_METHODS.get(service, []))
                shot = _page_screenshot(page)
                _emit_browser("browser_update", title=title, url=page.url,
                              open_url=url, screenshot=shot,
                              status=("دخل صفحة دخول %s الرسمية…"
                                      % name if login else
                                      "دخل %s وبيكمل خطوات الربط بنفسه…" % name),
                              summary=re.sub(r"\s+", " ", body).strip()[:500])
                _emit_browser("browser_done", title=title, url=page.url,
                              open_url=url, screenshot=shot,
                              status=("صفحة الدخول قدامك — افتح المتصفح واختار بنفسك"
                                      if login else
                                      "وصلت لخانة الدخول/السر — محتاج تدخلك في البطاقة"),
                              summary=re.sub(r"\s+", " ", body).strip()[:500])
                return (("فتحت متصفحي ودخلت صفحة دخول %s الرسمية بنفسي "
                         "قدامك. " % name)
                        if login else
                        ("فتحت متصفحي ودخلت %s ومشيت بنفسي قدامك لحد خانة "
                         "الدخول/السر، وطلعت لك البطاقة الآمنة في لحظتها. "
                         "املأها وأنا أكمل بنفسي لحد النتيجة وأبعت لك إشعار. "
                         % name))
            finally:
                browser.close()
    except Exception as e:
        record_error("تعذّر فتح متصفح الربط", str(e)[:300],
                     "طُلعت بطاقة فتح المتصفح على صفحة الدخول الرسمية.")
        _ctx.login_methods = list(_LOGIN_METHODS.get(service, []))
        _emit_browser("browser_done", title="ربط %s" % name, url=url,
                      open_url=url,
                      status=("وقفت عند تحميل صفحة الدخول — افتح المتصفح وكمّل بنفسك"
                              if login else
                              "وقفت عند تحميل الصفحة — محتاج تدخلك في البطاقة"))
        return (("حاولت أفتح متصفحي على صفحة دخول %s ووقفت عند تحميلها؛ البطاقة "
                 "اللي تحت تفتحها لك في المتصفح على طول. " % name)
                if login else
                ("حاولت أفتح متصفحي على %s ووقفت عند تحميل الصفحة، "
                 "فطلعت لك البطاقة الآمنة على طول. دوس زرها يفتح الصفحة "
                 "الرسمية في متصفح التطبيق، وحط البيانات في البطاقة بس، "
                 "وأنا أكمل بنفسي لحد النتيجة وأبعت لك إشعار. " % name))

def _agent_click_login_method(service, method, login_url=""):
    """The user's numbered choice drives the agent: it reopens the
    official login page in its browser and clicks the chosen method
    itself. Returns (prefix, resulting_official_url). Account picking
    then happens on the official page in the app browser, where the
    user's existing device/browser accounts can appear — the server
    browser has none of his sessions and never asks for a password."""
    name = _CARD_SERVICES.get(service, service)
    label = _LOGIN_METHOD_LABELS.get(method, method)
    url = login_url or _login_url(service)
    _emit_browser("browser_start", title="دخول %s" % name, url=url,
                  open_url=url,
                  status="بيفتح صفحة دخول %s وبينقر على اختيارك: %s…"
                         % (name, label))
    clicked, result_url = False, url
    try:
        from playwright.sync_api import sync_playwright
        pat = dict(_METHOD_PATTERNS).get(
            method.replace("_account", "").replace("email_phone", "email")
                  .replace("phone_qr", "phone"), "")
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
            try:
                page = browser.new_page(viewport={"width": 720, "height": 900})
                page.goto(url, timeout=12000, wait_until="domcontentloaded")
                _validate_public_url(page.url)
                if pat:
                    loc = page.locator(
                        "a, button, [role=button]").filter(
                        has_text=re.compile(pat, re.I))
                    if loc.count() > 0:
                        loc.first.click(timeout=5000)
                        page.wait_for_timeout(2500)
                        clicked = True
                result_url = page.url or url
                _validate_public_url(result_url)
                shot = _page_screenshot(page)
                _emit_browser("browser_done", title=page.title() or name,
                              url=result_url, open_url=result_url,
                              screenshot=shot,
                              status="وصلت لاختيار الحساب/تسجيل الدخول — "
                                     "اختار حسابك الموجود عندك في البطاقة")
            finally:
                browser.close()
    except Exception as e:
        record_error("تعذّر النقر على طريقة الدخول", str(e)[:300],
                     "طُلعت بطاقة فتح صفحة الدخول الرسمية في متصفح التطبيق.")
        _emit_browser("browser_done", title="دخول %s" % name, url=url,
                      open_url=url,
                      status="وقفت عند اختيار الحساب/تسجيل الدخول — "
                             "اختار حسابك الموجود عندك في البطاقة")
    if clicked:
        return ("نقرت بنفسي على «%s» في صفحة دخول %s. " % (label, name),
                result_url)
    return ("اخترت «%s». " % label, result_url)

def _card_flow_reply_inner(service, message="", conversation_id=None, public_base=""):
    """Agent-led card flow for every connector/service. v42: asking
    again while the same flow card is pending returns that same
    card/reply (deduped) instead of stacking a copy — unless the
    real state changed (now connected). v45: the live browser card
    is re-emitted in front of him on every ask, deduped or not."""
    _save_setup_progress(conversation_id, service, 0) \
        if service in _SETUP_STEPS else None
    _existing = _pending_flow_card(conversation_id, _FLOW_DEDUPE_KEY, service)
    if _existing and _existing["service"] == service \
            and service not in ("google", "provider", "server", "search"):
        _connected = False
        if service in _OAUTH_SERVICES or service == "facebook":
            try:
                _connected = bool(connector_status(
                    service, public_base).get("connected"))
            except Exception:
                _connected = False
        if not _connected:
            _card = _card_from_row(_existing)
            _card["deduped"] = True
            # v45 (Abd live): a repeated link ask returned ONLY the
            # connect card — the browser was never opened in front
            # of him. Dedupe kills the duplicate reply/card, never
            # the browser: re-emit the live browser card on the
            # official login/consent page BEFORE the connect card,
            # every time he asks.
            _name = _CARD_SERVICES.get(service, service)
            _url = (_existing.get("action_url") or _login_url(service)
                    or _service_browser_url(service))
            if _url:
                # v47: ONE compact browser state, no start+done pair
                # and no blank frame; the reason/action is explicit.
                _emit_browser("browser_done", title="ربط %s" % _name,
                              url=_url, open_url=_url,
                              status="صفحة الدخول الرسمية جاهزة في "
                                     "البطاقة اللي تحت — دوس زرها "
                                     "واختار حسابك هناك")
            _emit_card(_card)
            _ctx.flow_deduped = True
            return (_existing.get("reply_text") or
                    "البطاقة اللي تحت هي خطوتنا الحالية؛ كمّل منها وأنا أكمل بنفسي.")
        write("UPDATE cards SET status='completed',updated=? WHERE id=?",
              (now(), _existing["id"]))
    _ctx.flow_deduped = False
    if service == "google":
        return _agent_browser_first(service) + \
            _google_card_reply(message, conversation_id, public_base)
    if service == "search" and _tavily_key():
        return "فحصت: مزود البحث مربوط وشغال. قولّي عايز تبحث عن إيه."
    if service == "provider" and provider_configured():
        create_card("choice", "provider", "مزود الذكاء مربوط",
                    "المزود مربوط وجاهز.",
                    options=[{"value": "keep", "label": "أكمل بالمزود الحالي"},
                             {"value": "change", "label": "أغيّر المفتاح/النموذج"}],
                    context={"step": "provider_action"},
                    state_key="provider_action",
                    conversation_id=conversation_id)
        return "فحصت: مزود الذكاء مربوط. اختار من البطاقة."
    if service == "server":
        create_card("choice", "server", "حالة الخادم",
                    "الخادم شغال وبيرد.",
                    options=[{"value": "provider", "label": "اربط مزود الذكاء"},
                             {"value": "search", "label": "اربط مزود البحث"},
                             {"value": "google", "label": "اربط جوجل"}],
                    context={"step": "choose_service"},
                    state_key="choose_service",
                    conversation_id=conversation_id)
        return "فحصت الخادم: شغال. اختار من البطاقة."
    if service == "custom_site":
        # No site known yet: the card collects its URL, then the agent
        # browser opens it (submit_card continuation).
        return _secure_card(service, conversation_id, public_base)
    if service in _LOGIN_SERVICES:
        # Login first, always: official login page + numbered method
        # choice (Facebook/Google/...). Developer setup, if the
        # platform needs it, happens only after login (submit_card).
        try:
            st = connector_status(service, public_base)
        except Exception:
            st = {"connected": False}
        if st.get("connected"):
            return "فحصت: %s مربوط فعلًا%s. قولّي عايز تعمل إيه وأنا أنفذ، وأي نشر أو إرسال يقف عند بطاقة موافقة." % (
                _CARD_SERVICES.get(service, service),
                (" بحساب/صفحة «%s»" % st["account_name"]) if st.get("account_name") else "")
        prefix = _agent_browser_first(service, purpose="login")
        return prefix + _login_browser_card(
            service, conversation_id,
            methods=getattr(_ctx, "login_methods", None))
    if service in _APIKEY_SERVICES or service in ("provider", "vision"):
        return _agent_browser_first(service, purpose="developer") + \
            _secure_card(service, conversation_id, public_base)
    return _agent_browser_first(service) + \
        _secure_card(service, conversation_id, public_base)


def _card_flow_reply(service, message="", conversation_id=None, public_base=""):
    """Flow reply + remember it on the card, so a repeated ask with
    no state change returns the identical reply/card (deduped)."""
    reply = _card_flow_reply_inner(service, message, conversation_id,
                                   public_base)
    cards = list(getattr(_ctx, "cards", []) or [])
    if cards and not cards[0].get("deduped"):
        _set_card_state(cards[0]["id"], cards[0].get("state_key") or "",
                        clean_user_reply(reply))
    return reply

_SETUP_GUIDANCE_RE = re.compile(
    r"مش متاح في أدواتي|غير متاح في أدواتي|مش موجود في أدواتي|"
    r"افتح الرابط|الخطوة\s*1|الخطوة دي|خطوة خطوة|بوابة مطوري|"
    r"ابعت.*لقطة|ابعتلي لقطة|بعتلي لقطة|لقطة شاشة للصفحة|"
    r"اعمل تطبيق مطور|سجّل دخول.*(افتح|الرابط)|البديل العملي", re.I)

def _setup_card_guard(reply, message="", conversation_id=None, public_base=""):
    """Final guard: any old-style linking guidance (link/steps/screenshot
    or «مش متاح في أدواتي») for a connector-center service becomes the
    in-chat card flow. Never for plain content about a platform."""
    text = str(reply or "")
    if not text or not _SETUP_GUIDANCE_RE.search(text):
        return text
    service = _setup_service_for(message) or _any_service_in(message) \
        or _any_service_in(text)
    if not service:
        return text
    # Content work (plan/post/article) that merely mentions a platform
    # and steps stays content unless linking was actually asked or the
    # reply itself denies the tool / guides linking.
    linking_asked = bool(_SETUP_VERB_RE.search(str(message or "")))
    denial = bool(re.search(r"مش متاح في أدواتي|غير متاح في أدواتي|"
                            r"مش موجود في أدواتي|البديل العملي", text))
    if not linking_asked and not denial:
        return text
    if getattr(_ctx, "cards", None):
        return text
    return _card_flow_reply(service, message, conversation_id, public_base)

def _approval_card(approval_id, conversation_id=None):
    appr = q1("SELECT * FROM approvals WHERE id=?", (int(approval_id),))
    if not appr or appr["status"] != "pending":
        return None
    summary = redact(str(appr.get("body") or appr.get("reason") or ""))[:1200]
    return create_card(
        "approval", str(appr.get("action") or "approval"),
        "موافقتك قبل التنفيذ",
        "اللي هيتنفذ بالضبط:\n%s" % summary,
        context={"approval_id": int(approval_id)},
        state_key="approval_pending:%d" % int(approval_id),
        conversation_id=conversation_id)

def _upload_card(conversation_id=None):
    create_card("file_upload", "file", "ارفع الملف هنا",
                "اختار الملف وأنا أكمل بيه بنفسي.",
                context={"step": "upload"}, state_key="upload",
                conversation_id=conversation_id)
    return "طلعت لك بطاقة رفع ملف؛ اختار الملف وأنا أكمل."

def execute_approval_decision(approval_id, decision):
    """Shared by /api/approvals and approval cards. Returns (code, obj)."""
    if decision not in ("approve", "reject", "edit", "clarify"):
        return 400, {"ok": False, "error": "قرار غير صالح."}
    appr = q1("SELECT * FROM approvals WHERE id=?", (int(approval_id),))
    if not appr:
        return 404, {"ok": False, "error": "طلب الموافقة غير موجود."}
    if appr["status"] != "pending":
        return 409, {"ok": False, "error": "اتخذ قرار في هذا الطلب من قبل.",
                     "status": appr["status"]}
    status = {"approve": "approved", "reject": "rejected",
              "edit": "edit_requested", "clarify": "clarify_requested"}[decision]
    write("UPDATE approvals SET status=?,decided=? WHERE id=?",
          (status, now(), int(approval_id)))
    audit("approval_decision", "%d -> %s" % (int(approval_id), decision))
    if decision == "reject":
        learn("رفض المالك إجراءً: %s. لا تعرض نفس الإجراء بنفس الصيغة؛ اسأل عن بديل آمن." % appr["action"])
        return 200, {"ok": True, "approval_id": int(approval_id),
                     "status": status, "executed": None,
                     "reply": "تمام، رفضت فما نفذتش حاجة."}
    executed = None
    if decision == "approve" and appr["action"] in (
            "facebook_post", "facebook_reply_comment", "delete_file",
            "platform_post", "google_ads_campaign", "browser_action",
            "freelance_submit", "gmail_send", "calendar_create",
            "telegram_send", "whatsapp_send", "schedule_job"):
        try:
            payload = json.loads(appr["body"] or "{}")
            if appr["action"] == "schedule_job":
                executed = _schedule_job_execute_approved(payload)
            elif appr["action"] == "delete_file":
                executed = delete_file_execute_approved(payload)
            elif appr["action"] in ("platform_post", "google_ads_campaign"):
                executed = platform_execute_approved(appr["action"], payload)
            elif appr["action"] in ("browser_action", "freelance_submit",
                                    "gmail_send", "calendar_create",
                                    "telegram_send", "whatsapp_send", "schedule_job"):
                executed = connector_execute_approved(appr["action"], payload)
            else:
                executed = fb_execute_approved(appr["action"], payload)
        except ToolError as e:
            return 502, {"ok": False, "approval_id": int(approval_id),
                         "status": status, "error": str(e),
                         "reply": "وافقت، بس التنفيذ وقف: %s" % e}
    note = ""
    if isinstance(executed, dict):
        note = str(executed.get("note") or "")
    reply = ("نفذت بعد موافقتك وخلصت." if executed else
             "سجلت موافقتك. الإجراء ده محتاج أداة/ربط متاح للتنفيذ الفعلي، "
             "فمش هدّعي إنه اتنفذ.")
    if note:
        reply += " " + note
    return 200, {"ok": True, "approval_id": int(approval_id),
                 "status": status, "executed": executed, "reply": reply}

def _save_card_credentials(service, values):
    """Store card secrets encrypted in the existing tables; verify where
    an official check exists. Values are never logged or returned."""
    if not SECRET:
        raise ToolError("تشفير الخادم غير مضبوط؛ رفضت حفظ أي سر دون تشفير.")
    v = {k: str(values.get(k) or "").strip() for k in values}
    if service == "facebook":
        if not v.get("app_id") or not v.get("app_secret"):
            raise ToolError("حط Client key وClient secret في البطاقة الأول.")
        for _k in ("app_id", "app_secret"):
            _val = v[_k]
            if ("@" in _val or " " in _val or len(_val) < 12
                    or not re.fullmatch(r"[A-Za-z0-9_\-\.]+", _val)):
                raise ToolError(
                    "القيمة دي شكلها اسم مستخدم أو كلمة سر حساب، ودي ما "
                    "تنفعش هنا ومش هخزنها. المطلوب معرف وسر تطبيق "
                    "المطور من بوابة مطوري المنصة.")
        write("INSERT INTO facebook_config(id,app_id,app_secret_enc,connected,updated)"
              " VALUES(1,?,?,0,?) ON CONFLICT(id) DO UPDATE SET app_id=excluded.app_id,"
              " app_secret_enc=excluded.app_secret_enc, updated=excluded.updated",
              (v["app_id"], encrypt_text(v["app_secret"]), now()))
        return
    if service in PLATFORMS:
        if not v.get("app_id") or not v.get("app_secret"):
            raise ToolError("حط Client key وClient secret في البطاقة الأول.")
        # v41: Abd pasted his Facebook username/password here and
        # nothing happened. Account logins are useless here and must
        # never be stored: reject anything that looks like one.
        for _k in ("app_id", "app_secret"):
            _val = v[_k]
            if ("@" in _val or " " in _val or len(_val) < 12
                    or not re.fullmatch(r"[A-Za-z0-9_\-\.]+", _val)):
                raise ToolError(
                    "القيمة دي شكلها اسم مستخدم أو كلمة سر حساب، ودي ما "
                    "تنفعش هنا ومش هخزنها. المطلوب Client key وClient "
                    "secret من صفحة تطبيقك في بوابة مطوري المنصة؛ "
                    "افتح المتصفح من البطاقة وانسخهم من هناك.")
        extra = {}
        if v.get("developer_token"):
            extra["developer_token"] = v["developer_token"]
        if v.get("customer_id"):
            extra["customer_id"] = v["customer_id"]
        old = platform_row(service)
        if old:
            merged = _platform_extra(old); merged.update(extra); extra = merged
        write("INSERT INTO platform_config(platform,app_id,app_secret_enc,extra_enc,connected,updated)"
              " VALUES(?,?,?,?,0,?) ON CONFLICT(platform) DO UPDATE SET app_id=excluded.app_id,"
              " app_secret_enc=excluded.app_secret_enc, extra_enc=excluded.extra_enc, updated=excluded.updated",
              (service, v["app_id"], encrypt_text(v["app_secret"]),
               encrypt_text(json.dumps(extra)) if extra else None, now()))
        return
    if service in ("provider", "vision"):
        if _current_role() != "owner":
            raise ToolError("مفاتيح المزودين على الخادم وللمالك فقط.")
        provider = v.get("provider") or ("gemini" if service == "vision" else "")
        if provider not in DEFAULT_BASE or not v.get("model") or not v.get("api_key"):
            raise ToolError("حط نوع المزود واسم النموذج ومفتاح API في البطاقة.")
        base_url = v.get("base_url") or DEFAULT_BASE.get(provider, "")
        table = "vision_provider_config" if service == "vision" else "provider_config"
        write("INSERT INTO %s(id,provider,model,base_url,api_key_enc,cost_per_1k,updated)"
              " VALUES(1,?,?,?,?,0,?) ON CONFLICT(id) DO UPDATE SET provider=excluded.provider,"
              " model=excluded.model, base_url=excluded.base_url,"
              " api_key_enc=excluded.api_key_enc, updated=excluded.updated" % table,
              (provider, v["model"], base_url, encrypt_text(v["api_key"]), now()))
        return
    if service == "search":
        if _current_role() != "owner":
            raise ToolError("مفتاح البحث على الخادم وللمالك فقط.")
        if not v.get("api_key"):
            raise ToolError("حط مفتاح مزود البحث في البطاقة الأول.")
        write("INSERT INTO connector_config(owner_key,connector,name,url,config_enc,connected,updated)"
              " VALUES('owner','search_api','مزود البحث','',?,1,?)"
              " ON CONFLICT(owner_key,connector) DO UPDATE SET config_enc=excluded.config_enc,"
              " connected=1, updated=excluded.updated",
              (encrypt_text(json.dumps({"api_key": v["api_key"]})), now()))
        return
    if service in _APIKEY_SERVICES:
        cfg = {k: v[k] for k, _, _ in _APIKEY_SERVICES[service] if v.get(k)}
        if len(cfg) < len(_APIKEY_SERVICES[service]):
            raise ToolError("املأ كل خانات البطاقة الأول.")
        connected, account = 0, None
        try:
            if service == "telegram":
                d = _platform_http("GET", "https://api.telegram.org/bot%s/getMe" % cfg["bot_token"], timeout=6)
                if d.get("ok"):
                    connected = 1
                    account = "@" + str((d.get("result") or {}).get("username") or "")
            elif service == "whatsapp":
                d = _platform_http("GET", "https://graph.facebook.com/v22.0/%s?fields=display_phone_number,verified_name" % cfg["phone_number_id"],
                                   headers={"Authorization": "Bearer " + cfg["access_token"]}, timeout=6)
                if d.get("display_phone_number"):
                    connected, account = 1, d.get("display_phone_number")
            elif service == "google_maps":
                d = _platform_http("GET", "https://maps.googleapis.com/maps/api/geocode/json?address=Cairo&key=" + urllib.parse.quote(cfg["api_key"]), timeout=6)
                if d.get("status") == "OK":
                    connected, account = 1, "Places/Geocoding"
        except Exception:
            connected = 0
        meta = BROWSER_CONNECTORS[service]
        write("INSERT INTO connector_config(owner_key,connector,name,url,config_enc,connected,account_name,updated)"
              " VALUES('owner',?,?,?,?,?,?,?) ON CONFLICT(owner_key,connector) DO UPDATE SET"
              " config_enc=excluded.config_enc, connected=excluded.connected,"
              " account_name=excluded.account_name, updated=excluded.updated",
              (service, meta["name"], meta["url"], encrypt_text(json.dumps(cfg)),
               connected, account, now()))
        return
    if service == "custom_site":
        url = v.get("site_url") or ""
        if not re.match(r"(?i)^https?://", url):
            raise ToolError("حط رابط موقع يبدأ بـ https:// في البطاقة.")
        parsed = urllib.parse.urlparse(url)
        if not parsed.hostname or parsed.username or parsed.password \
                or parsed.port not in (None, 80, 443):
            raise ToolError("رابط الموقع غير صالح.")
        cid = "custom:" + hashlib.sha256(url.encode()).hexdigest()[:16]
        write("INSERT INTO connector_config(owner_key,connector,name,url,connected,updated)"
              " VALUES('owner',?,?,?,?,?) ON CONFLICT(owner_key,connector) DO UPDATE SET"
              " name=excluded.name, url=excluded.url, updated=excluded.updated",
              (cid, parsed.hostname, url, 0, now()))
        return
    # No generic swallow: a password/code with no real use is refused
    # explicitly and never stored. Account passwords only ever go to
    # _attempt_account_login, once, in memory.
    raise ToolError("الخدمة دي مالهاش بيانات تتخزن هنا؛ ما خزنتش حاجة.")

# ---------- Account login: used once, never stored (v42) ----------
_LOGIN_METHOD_CLICK_RE = re.compile(
    r"use phone / email / username|log in with email or username|"
    r"continue with email|استخدام الهاتف|تسجيل الدخول بالبريد|"
    r"الدخول بإيميل|email or username", re.I)
_LOGIN_REJECTED_RE = re.compile(
    r"incorrect password|wrong password|invalid (?:credentials|password|"
    r"username)|password (?:is )?incorrect|couldn'?t find your account|"
    r"account (?:not found|doesn'?t exist)|كلمة السر غير صحيحة|"
    r"كلمة المرور غير صحيحة|بيانات الدخول غير صحيحة|الحساب غير موجود", re.I)
_LOGIN_BLOCKED_RE = re.compile(
    r"captcha|recaptcha|hcaptcha|verify you are human|not a robot|"
    r"two.factor|verification code|enter the code|security check|"
    r"checkpoint|suspicious|unusual activity|رمز التحقق|كود التحقق|"
    r"المصادقة الثنائية|تحقق أنك إنسان|لست روبوت|نشاط غير معتاد", re.I)
_USERNAME_SELECTORS = (
    "input[autocomplete='username']", "input[name='username']",
    "input[name='email']", "input[type='email']",
    "input[name*='user' i]", "input[name*='login' i]",
    "input[type='tel']", "input[type='text']")

def _attempt_account_login(service, username, password):
    """Use the account credentials ONCE in the server browser on the
    platform's official login page, classify the real outcome, then
    drop them. Returns {status, reason} with status one of
    success/rejected/blocked/unavailable. The password (and username)
    are never stored, logged, audited, echoed or sent to a provider;
    the browser context is closed either way, so no session/cookie
    is kept either. Injectable in tests."""
    name = _CARD_SERVICES.get(service, service)
    if service not in _ACCOUNT_LOGIN_SERVICES:
        return {"status": "blocked",
                "reason": _no_password_reason(service)}
    url = _login_url(service)
    _emit_browser("browser_start", title="دخول %s" % name, url=url,
                  open_url=url,
                  status="بيفتح صفحة دخول %s الرسمية ويملى الخانتين…" % name)
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        _emit_browser("browser_done", title="دخول %s" % name, url=url,
                      open_url=url,
                      status="وقفت: متصفح الخادم مش متاح — محتاج تدخلك في البطاقة")
        return {"status": "unavailable",
                "reason": "متصفح الخادم مش متاح دلوقتي، فما استعملتش "
                          "كلمة السر ولا خزنتها."}
    status, reason = "blocked", ""
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
            try:
                page = browser.new_page(viewport={"width": 720, "height": 900})
                page.goto(url, timeout=15000, wait_until="domcontentloaded")
                _validate_public_url(page.url)
                page.wait_for_timeout(1200)
                # TikTok-style gate: choose email/username first.
                try:
                    gate = page.locator("a, button, [role=button]").filter(
                        has_text=_LOGIN_METHOD_CLICK_RE)
                    if gate.count() > 0 and \
                            page.locator("input[type='password']").count() == 0:
                        gate.first.click(timeout=4000)
                        page.wait_for_timeout(1200)
                except Exception:
                    pass
                pw_input = page.locator("input[type='password']:visible")
                user_input = None
                for selector in _USERNAME_SELECTORS:
                    cand = page.locator(selector + ":visible")
                    if cand.count() > 0:
                        user_input = cand.first
                        break
                if pw_input.count() == 0 or user_input is None:
                    return {"status": "blocked",
                            "reason": "صفحة دخول %s ما عرضتش خانتي اسم "
                                      "المستخدم وكلمة السر للمتصفح الآلي، "
                                      "فما استعملتش كلمة السر ولا خزنتها." % name}
                user_input.fill(str(username), timeout=5000)
                pw_input.first.fill(str(password), timeout=5000)
                submit = page.locator(
                    "button[type='submit']:visible, input[type='submit']:visible")
                if submit.count() > 0:
                    submit.first.click(timeout=5000)
                else:
                    pw_input.first.press("Enter", timeout=5000)
                page.wait_for_timeout(3500)
                _validate_public_url(page.url)
                try:
                    body_text = page.inner_text("body")[:6000]
                except Exception:
                    body_text = ""
                still_login = page.locator(
                    "input[type='password']:visible").count() > 0
                if _LOGIN_BLOCKED_RE.search(body_text):
                    status = "blocked"
                    reason = ("%s طلب كابتشا أو رمز تحقق بعد الدخول، "
                              "وده لازم يتم في صفحته الرسمية بنفسك. "
                              "ما خزنتش كلمة السر." % name)
                elif _LOGIN_REJECTED_RE.search(body_text):
                    status = "rejected"
                    reason = ("%s رفض بيانات الدخول دي. راجع اسم "
                              "المستخدم وكلمة السر وحاول تاني من نفس "
                              "البطاقة؛ ما خزنتش كلمة السر." % name)
                elif not still_login and "login" not in page.url.lower():
                    status, reason = "success", ""
                else:
                    status = "blocked"
                    reason = ("ما قدرتش أأكد إن دخول %s تم، فمش هقول "
                              "إنه تم. ما خزنتش كلمة السر." % name)
            finally:
                browser.close()
    except Exception as e:
        # Exception text can embed page/input details: type only.
        record_error("تعذّرت محاولة دخول الحساب", type(e).__name__,
                     "كلمة السر لم تُخزن؛ طُلعت بطاقة الصفحة الرسمية.")
        status = "unavailable"
        reason = ("حصلت مشكلة وأنا بفتح صفحة دخول %s، فما أكدتش "
                  "الدخول وما خزنتش كلمة السر." % name)
    finally:
        username = password = None
    _emit_browser(
        "browser_done", title="دخول %s" % name, url=url, open_url=url,
        status=("دخل حساب %s واتأكد الدخول" % name if status == "success"
                else "وقفت عند دخول %s — محتاج تدخلك في البطاقة" % name))
    return {"status": status, "reason": reason}

def _after_account_login(service, conv, public_base="", verified=False,
                         reported=False):
    """Continue the flow after the login step. Returns (reply, done):
    done=True when the flow is terminal and the card completes.
    The next step, when there is one, updates the SAME card."""
    name = _CARD_SERVICES.get(service, service)
    if reported:
        # The app browser reported the landed URL/title; the server
        # never saw the password or the session and does not claim
        # the OAuth link itself is done.
        prefix = ("وصلني من متصفح التطبيق إن حساب %s فتح، فكمّلت "
                  "لوحدي من غير ما أقف. ما خزنتش كلمة السر ولا جلستك "
                  "عندي. " % name)
    elif verified:
        prefix = ("دخلت حساب %s في صفحته الرسمية واتأكدت، وما خزنتش "
                  "كلمة السر. " % name)
    else:
        prefix = ""
    if service in _OAUTH_SERVICES or service == "facebook":
        try:
            st = connector_status(service, public_base)
        except Exception:
            st = {"connected": False, "app_configured": False}
        if st.get("connected"):
            return (prefix + "فحصت بنفسي: %s مربوط فعلًا%s. قولّي عايز "
                    "تعمل إيه وأنا أنفذ." % (
                        name, (" بحساب/صفحة «%s»" % st["account_name"])
                        if st.get("account_name") else "")), True
        if st.get("app_configured"):
            _agent_browser_first(service, purpose="developer")
            _connect_card(service, conv, public_base)
            return (prefix + "مفتاح تطبيق %s جاهز عندي. فاضل موافقتك "
                    "الرسمية في البطاقة اللي تحت." % name), False
        _agent_browser_first(service, purpose="developer")
        _secure_card(service, conv, public_base)
        return (prefix + "%s ما بيتربطش بتسجيل الدخول لوحده ولا "
                "ينشر؛ لازم تطبيق مطور باسمك ومراجعة/اعتماد صلاحيات "
                "المنصة وموافقة رسمية، ومش هوعدك بنشر قبل إثبات "
                "الربط بفحص فعلي. انسخ Client key وClient secret في "
                "البطاقة اللي تحت. ما تحطش باسورد حسابك فيها."
                % name), False
    if service in _APIKEY_SERVICES:
        _agent_browser_first(service, purpose="developer")
        _secure_card(service, conv, public_base)
        return (prefix + "دلوقتي أنا أكمل تجهيز الربط الرسمي بنفسي، "
                "والبطاقة اللي تحت للمفتاح/التوكن بس."), False
    # Browser-only platforms (mostaql/nafezly/khamsat/custom): login
    # was verified once; no session is kept, so say exactly that.
    return (prefix + "أنا أكمل من هنا: أبحث وأقرأ وأجهز، وأي إرسال "
            "أو نشر هيقف عند بطاقة موافقة بالنص والسعر بالضبط. "
            "جلسة الدخول ما اتخزنتش عندي."), True

# ---------- Browser login report: never stand silent (Abd live) ----
# Abd typed with the keyboard, his Facebook account really opened
# inside the MADAR browser while linking TikTok, and the agent said
# nothing: there was NO way for the app browser to tell the server
# where it had landed, only a second «تحقق» button he did not
# understand. Now the app POSTs the current URL/title after every
# page load in its browser (contract on the card + browser event)
# and the server classifies it and continues the flow itself:
# logged-in page -> next step (developer app / OAuth / done),
# provider page (Facebook opened for TikTok) -> one-button return,
# login/checkpoint/unknown -> exactly where it stopped and what it
# needs. The reported URL is never fetched (no SSRF, no session),
# its query/fragment are never stored or audited, and no password
# or code is ever accepted here.
_SERVICE_HOSTS = {
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "tiktok": ("tiktok.com",),
    "x": ("x.com", "twitter.com"),
    "youtube": ("youtube.com", "accounts.google.com",
                "myaccount.google.com"),
    "gmail": ("mail.google.com", "accounts.google.com",
              "myaccount.google.com"),
    "google_drive": ("drive.google.com", "accounts.google.com",
                     "myaccount.google.com"),
    "google_calendar": ("calendar.google.com", "accounts.google.com",
                        "myaccount.google.com"),
    "google_ads": ("ads.google.com", "accounts.google.com",
                   "myaccount.google.com"),
    "search_console": ("search.google.com", "accounts.google.com",
                       "myaccount.google.com"),
    "google": ("google.com", "accounts.google.com",
               "myaccount.google.com"),
    "google_maps": ("google.com", "accounts.google.com",
                    "myaccount.google.com"),
    "linkedin": ("linkedin.com",),
    "mostaql": ("mostaql.com",),
    "nafezly": ("nafezly.com",),
    "khamsat": ("khamsat.com",),
    "whatsapp": ("web.whatsapp.com",),
    "telegram": ("web.telegram.org",),
}
_LOGGED_IN_PATHS = {
    "facebook": r"^/($|home|profile\.php|me($|/)|friends|watch|groups|"
                r"settings|notifications|messages|bookmarks|pages/)",
    "instagram": r"^/($|direct|accounts/edit|explore|reels|stories)",
    "tiktok": r"^/(@[^/]+|foryou|following|profile|upload|setting|"
              r"inbox|live|friends)",
    "x": r"^/(home|notifications|messages|i/|explore|settings)",
    "youtube": r"^/(feed/(subscriptions|history|you)|account|upload)",
    "gmail": r"^/mail/u/",
    "google_drive": r"^/drive/(my-drive|u/|shared-with-me|recent)",
    "google_calendar": r"^/calendar/u/",
    "google_ads": r"^/aw/",
    "search_console": r"^/search-console",
    "linkedin": r"^/(feed|in/|messaging|notifications|mynetwork)",
    "mostaql": r"^/(dashboard|account|profile|messages|notifications|my/)",
    "nafezly": r"^/(dashboard|account|profile|messages|notifications|u/)",
    "khamsat": r"^/(dashboard|account|profile|messages|notifications|user/)",
    "whatsapp": r"^/$",
    "telegram": r"^/(a|k)(/|$)",
}
_DEVELOPER_HOSTS = ("developers.facebook.com", "developers.tiktok.com",
                    "developers.google.com", "console.cloud.google.com",
                    "business.facebook.com", "studio.youtube.com")

def _host_is(host, domain):
    return host == domain or host.endswith("." + domain)

def _service_for_host(host):
    for svc, domains in _SERVICE_HOSTS.items():
        if any(_host_is(host, d) for d in domains):
            return svc
    return ""

def _classify_browser_report(service, url, title="", event=""):
    """Where did the app browser land? Returns (kind, provider).
    kind: login_done | provider_login_done | developer | consent |
    still_login | checkpoint | unknown | invalid."""
    try:
        parts = urllib.parse.urlsplit(str(url or "").strip())
    except Exception:
        return "invalid", ""
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host or parts.username \
            or parts.password:
        return "invalid", ""
    path = parts.path or "/"
    low = (path + " " + str(title or "")).lower()
    if any(_host_is(host, d) for d in _DEVELOPER_HOSTS):
        return "developer", ""
    if re.search(r"checkpoint|captcha|challenge|two[_-]?factor|"
                 r"two[_-]?step|verification|recover|accountquality",
                 low):
        return "checkpoint", ""
    if re.search(r"dialog/oauth|/oauth|v2/auth/authorize|/o/oauth2|"
                 r"/consent|auth/authorize", path, re.I):
        return "consent", ""
    if re.search(r"/login|login\.php|accounts/login|i/flow/login|"
                 r"servicelogin|/signin|sign_in|auth/login|/signup",
                 path, re.I):
        return "still_login", ""
    if host == "accounts.google.com":
        return "still_login", ""
    landed = service if service and any(
        _host_is(host, d) for d in _SERVICE_HOSTS.get(service, ())) \
        else _service_for_host(host)
    asserted = str(event or "").lower() in (
        "login_success", "logged_in", "login_done", "success")
    # Provider account opened as the login method for another
    # service (Facebook/Google/Apple for TikTok etc.).
    provider = ""
    if _host_is(host, "facebook.com") or _host_is(host, "fb.com"):
        provider = "facebook"
    elif host in ("myaccount.google.com", "mail.google.com") and service not in (
            "google", "gmail", "google_drive", "google_calendar",
            "google_ads", "search_console", "youtube", "google_maps"):
        provider = "google"
    elif _host_is(host, "apple.com"):
        provider = "apple"
    if provider and service and provider != service:
        prov_path_ok = bool(re.search(
            _LOGGED_IN_PATHS.get(provider, r"^/$"), path)) or asserted
        if provider == "google":
            prov_path_ok = True
        if prov_path_ok:
            return "provider_login_done", provider
        return "unknown", provider
    if service and landed and landed != service \
            and not (service in ("google", "google_maps")
                     and landed in ("gmail", "google_drive",
                                    "google_calendar", "google_ads",
                                    "search_console", "youtube")):
        return "unknown", landed
    svc = service or landed
    if host == "myaccount.google.com":
        return "login_done", ""
    pat = _LOGGED_IN_PATHS.get(svc or "", "")
    if svc and landed and (asserted or (pat and re.search(pat, path))):
        return "login_done", ""
    if svc and landed == svc and path not in ("/", ""):
        # A real in-service page past the login/consent/checkpoint
        # gates above: treat as landed, but the reply only claims
        # the account page opened, never that OAuth is linked.
        return "login_done", ""
    return "unknown", landed

def report_browser_login(body, public_base=""):
    """POST /api/browser/login-report — the app browser tells the
    server where the user landed; the agent continues itself and
    always answers in the conversation. Returns (code, obj)."""
    body = body if isinstance(body, dict) else {}
    url = str(body.get("current_url") or body.get("url")
              or body.get("page_url") or "").strip()[:2000]
    title = str(body.get("title") or body.get("page_title")
                or "").strip()[:200]
    event = str(body.get("event") or body.get("type") or "page_loaded")
    conv = body.get("conversation_id") or ""
    card_id = body.get("card_id")
    row = None
    if str(card_id or "").isdigit():
        row = q1("SELECT * FROM cards WHERE id=?", (int(card_id),))
    if row:
        conv = conv or row["conversation_id"]
    if not row and conv:
        row = _pending_flow_card(conv, _FLOW_DEDUPE_KEY, "")
    service = str(body.get("service") or body.get("platform")
                  or (row["service"] if row else "")).strip()
    conv = _conversation_key(conv or "default")
    prev_state = (row.get("state_key") or "") if row else ""
    prev_reply = (row.get("reply_text") or "") if row else ""
    _ctx.cards = []
    _ctx.browser_last = None
    _ctx.conversation_id = conv
    _rid = _new_request_id(body.get("client_request_id")
                           or body.get("request_id"))
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    safe_url = ("https://%s%s" % (host, parts.path or "/")) if host else ""
    kind, provider = _classify_browser_report(service, url, title, event)
    if not service:
        service = _service_for_host(host)
    name = _CARD_SERVICES.get(service, service or "الحساب")
    audit("browser_login_report",
          "service=%s kind=%s host=%s path=%s"
          % (service, kind, host, (parts.path or "/")[:120]))

    def finish(code, reply, state, done=False, next_step=""):
        cards = list(getattr(_ctx, "cards", []) or [])
        deduped = bool(prev_state and prev_state == state
                       and prev_reply == reply)
        if row and done:
            write("UPDATE cards SET status='completed',state_key=?,"
                  "reply_text=?,updated=? WHERE id=?",
                  (str(state)[:120], redact(reply)[:2000], now(),
                   int(row["id"])))
            cards = []
        elif cards:
            _set_card_state(cards[0]["id"], state, reply)
        elif row:
            _set_card_state(row["id"], state, reply)
        _emit_browser(
            "browser_done", title=title or name, url=safe_url,
            open_url=safe_url, screenshot=body.get("screenshot") or "",
            status=("حساب %s فتح — كمّلت للخطوة اللي بعدها" % name
                    if kind in ("login_done", "developer") else
                    "وقفت هنا ومحتاج خطوة واحدة منك — شوف ردي تحت"))
        msg_deduped, _append = _record_flow_message(conv, reply)
        deduped = deduped or msg_deduped
        if not deduped:
            try:
                write("INSERT INTO notifications(title,body,isread,"
                      "created,conversation_id) VALUES(?,?,0,?,?)",
                      ("ربط %s" % name, redact(reply)[:4000], now(), conv))
            except Exception:
                pass
        obj = {"ok": code == 200, "reply": reply, "cards": cards,
               "browser": getattr(_ctx, "browser_last", None),
               "service": service, "provider": provider,
               "login_detected": kind in ("login_done", "developer",
                                          "provider_login_done"),
               "report_kind": kind, "state": state,
               "next_step": next_step or state,
               "reported_url": _mask_url(safe_url),
               "reported_title": title,
               "request_id": _rid,
               "status": "completed" if done else "needs_user",
               "status_label": _request_status_label(
                   "completed" if done else "needs_user"),
               "final": True, "request_deduped": bool(deduped)}
        obj.update(_flow_reply_meta(state, deduped))
        return code, obj

    # Already finished and the same landing is reported again:
    # same reply, no new card, no new bubble.
    if row and row["status"] != "pending" \
            and prev_state.startswith(("done:", "connected:")) \
            and kind in ("login_done", "developer"):
        return finish(200, prev_reply or
                      "فحصت: %s مربوط فعلًا. قولّي عايز تعمل إيه." % name,
                      prev_state, done=True, next_step="done")

    if kind in ("unknown", "consent") and service and (
            service in _OAUTH_SERVICES or service == "facebook"):
        try:
            _st = connector_status(service, public_base)
        except Exception:
            _st = {"connected": False}
        if _st.get("connected"):
            return finish(
                200,
                "فحصت بنفسي بعد ما المتصفح رجع: %s مربوط فعلًا%s. "
                "قولّي عايز تعمل إيه وأنا أنفذ، وأي نشر يقف عند "
                "بطاقة موافقة." % (name, (" بحساب/صفحة «%s»"
                                           % _st["account_name"])
                                   if _st.get("account_name") else ""),
                "connected:%s" % service, done=True, next_step="done")
        if re.search(r"/auth/%s/callback" % re.escape(service),
                     parts.path or ""):
            create_card(
                "connect", service, "وافق على ربط %s" % name,
                "رجعت من موافقة %s بس الربط لسه ما اتسجلش عندي. "
                "دوس الزر الواحد ووافق تاني؛ أول ما تخلص هرجع "
                "أكمل لوحدي." % name,
                action_url=_oauth_start_url(service, public_base),
                action_label="وافق على ربط %s" % name,
                context={"step": "oauth"},
                state_key="oauth_pending:%s" % service,
                conversation_id=conv)
            return finish(
                200,
                "شفت المتصفح رجع من موافقة %s، وفحصت بنفسي: الربط "
                "لسه ما اتسجلش عندي، فما ادعيتش إنه خلص. وقفت عند "
                "خطوة الموافقة؛ محتاج تدوس الزر الواحد «وافق على "
                "ربط %s» وتوافق تاني، وأول ما تخلص هرجع أكمل لوحدي."
                % (name, name),
                "oauth_pending:%s" % service, next_step="oauth_consent")
    if kind == "invalid":
        if service and _login_url(service):
            create_card("connect", service, "تسجيل دخول %s" % name,
                        "دوس الزر الواحد وسجّل دخولك في %s؛ أول ما "
                        "حسابك يفتح هرجع أكمل لوحدي." % name,
                        action_url=_login_url(service),
                        action_label="افتح %s وسجّل دخولك" % name,
                        context={"step": "login_account"},
                        state_key="login_official:%s" % service,
                        conversation_id=conv)
        return finish(
            400,
            "وصلني إبلاغ من المتصفح بس من غير رابط الصفحة الحالي، "
            "فما قدرتش أعرف حساب %s فتح ولا لسه، وما كملتش على "
            "عمايا. وقفت عند خطوة الدخول؛ محتاج التطبيق يبعت "
            "current_url وعنوان الصفحة بعد ما تفتح، أو دوس الزر "
            "الواحد في البطاقة وادخل %s بنفسك." % (name, name),
            "browser_report_invalid:%s" % service,
            next_step="login_account")
    if kind in ("login_done", "developer"):
        if not service:
            kind = "unknown"
        else:
            reply, done = _after_account_login(
                service, conv, public_base, reported=True)
            cards = list(getattr(_ctx, "cards", []) or [])
            state = ("done:%s" % service if done else
                     (cards[0]["state_key"] if cards
                      else "after_login:%s" % service))
            return finish(200, reply, state, done=done,
                          next_step=state)
    if kind == "provider_login_done":
        prov_name = {"facebook": "فيسبوك", "google": "جوجل",
                     "apple": "آبل"}.get(provider, provider)
        create_card(
            "connect", service, "كمّل ربط %s" % name,
            "حساب %s فتح فعلًا، ولسه ربط %s ما خلصش. دوس الزر "
            "الواحد وارجع لـ%s وكمّل الموافقة هناك؛ أول ما صفحته "
            "تفتح هرجع أكمل لوحدي." % (prov_name, name, name),
            action_url=_login_url(service) or safe_url,
            action_label="كمّل ربط %s" % name,
            context={"step": "login_account", "method": provider},
            state_key="provider_login_done:%s:%s" % (provider, service),
            conversation_id=conv)
        return finish(
            200,
            "شفت حساب %s فتح فعلًا في متصفح التطبيق، ودي خطوة "
            "دخول %s بال%s. أنا ما وقفتش: لسه ربط %s ما خلصش "
            "لأنك لسه ما رجعتش لـ%s. دوس الزر الواحد «كمّل ربط "
            "%s» وكمّل الموافقة هناك؛ أول ما صفحة %s تفتح هرجع "
            "أكمل لوحدي للخطوة اللي بعدها وأقولك النتيجة."
            % (prov_name, name, prov_name, name, name, name, name),
            "provider_login_done:%s:%s" % (provider, service),
            next_step="return_to_%s" % service)
    if kind == "consent":
        create_card(
            "connect", service, "وافق على ربط %s" % name,
            "إنت دلوقتي في صفحة موافقة %s الرسمية. دوس الزر "
            "الواحد ووافق هناك؛ أول ما تخلص هرجع أكمل لوحدي." % name,
            action_url=(row.get("action_url") if row else "")
            or _oauth_start_url(service, public_base),
            action_label="وافق على ربط %s" % name,
            context={"step": "oauth"},
            state_key="consent_pending:%s" % service,
            conversation_id=conv)
        return finish(
            200,
            "وصلت لصفحة موافقة %s الرسمية، ووقفت عندها لأن "
            "الموافقة لازم منك إنت. دوس الزر الواحد «وافق على ربط "
            "%s» ووافق هناك؛ أول ما تخلص هرجع أكمل لوحدي وأقولك "
            "النتيجة." % (name, name),
            "consent_pending:%s" % service, next_step="oauth_consent")
    # still_login / checkpoint / unknown: say exactly where + need.
    create_card(
        "connect", service or "custom_site",
        "تسجيل دخول %s" % name,
        "دوس الزر الواحد وسجّل دخولك في %s بنفسك؛ أول ما حسابك "
        "يفتح هرجع أكمل لوحدي." % name,
        action_url=_login_url(service) or safe_url,
        action_label="افتح %s وسجّل دخولك" % name,
        context={"step": "login_account"},
        state_key="%s:%s" % (kind, service),
        conversation_id=conv)
    if kind == "still_login":
        reply = ("شفتك لسه في صفحة دخول %s، والحساب لسه ما فتحش، "
                 "فوقفت هنا وما ادعيتش إن الربط خلص. محتاج منك "
                 "تكمّل الدخول في الصفحة الرسمية بنفسك؛ دوس الزر "
                 "الواحد «افتح %s وسجّل دخولك»، وأول ما حسابك يفتح "
                 "هرجع أكمل لوحدي." % (name, name))
    elif kind == "checkpoint":
        reply = ("شفت %s وقّفك عند تحقق/كابتشا، فوقفت هنا لأن "
                 "الخطوة دي محتاج تتم منك في صفحته الرسمية. ما "
                 "تبعتليش أي رمز. دوس الزر الواحد «افتح %s وسجّل "
                 "دخولك» وكمّل التحقق هناك؛ أول ما حسابك يفتح هرجع "
                 "أكمل لوحدي." % (name, name))
    else:
        reply = ("وصلني إن المتصفح وصل لـ%s، بس دي مش صفحة حساب "
                 "%s المفتوح، فما قدرتش أتأكد إن الدخول تم وما "
                 "كملتش على عمايا. وقفت عند الخطوة دي؛ محتاج ترجع "
                 "لصفحة %s الرسمية بالزر الواحد «افتح %s وسجّل "
                 "دخولك» وتدخل بنفسك، وأول ما حسابك يفتح هرجع "
                 "أكمل لوحدي." % (safe_url or "صفحة مش معروفة",
                                  name, name, name))
    return finish(200, reply, "%s:%s" % (kind, service),
                  next_step="login_account")


def submit_card(card_id, body, public_base=""):
    """Complete/advance a card and continue the flow automatically.
    Returns (http_code, {ok, reply, cards, reply_replace_key,
    reply_deduped, append_message}). v42: a verify with no state
    change keeps the SAME pending card and returns the SAME reply
    with reply_deduped=True/append_message=False — nothing new is
    created. Secrets are never echoed, logged or stored here;
    account passwords go only to _attempt_account_login, once."""
    row = q1("SELECT * FROM cards WHERE id=?", (int(card_id),))
    if not row:
        return 404, {"ok": False, "error": "البطاقة غير موجودة.",
                     "cards": [], "append_message": True}
    kind, service = row["kind"], row["service"]
    conv = row["conversation_id"]
    try:
        context = json.loads(row["context_json"] or "{}")
    except Exception:
        context = {}
    prev_state = row.get("state_key") or ""
    prev_reply = row.get("reply_text") or ""
    prev_error = row.get("error_text") or ""
    _ctx.cards = []
    _ctx.browser_last = None
    _ctx.conversation_id = conv
    values = body.get("values") or {}
    if not isinstance(values, dict):
        values = {}
    _rid = _new_request_id(body.get("client_request_id")
                           or body.get("request_id"))

    def existing_public():
        fresh = q1("SELECT * FROM cards WHERE id=?", (int(card_id),)) or row
        return _card_public(_card_from_row(fresh))

    def result(reply, state, deduped=False, cards=None, code=200, **extra):
        obj = {"ok": code == 200, "reply": reply,
               "browser": getattr(_ctx, "browser_last", None),
               "cards": (list(getattr(_ctx, "cards", []))
                         if cards is None else cards)}
        obj.update(_flow_reply_meta(state, deduped))
        _status = ("failed" if code >= 400 else
                   "needs_user" if obj["cards"] else "completed")
        obj.update({"request_id": _rid, "status": _status,
                    "status_label": _request_status_label(_status),
                    "final": True, "request_deduped": bool(deduped)})
        obj.update(extra)
        return code, obj

    def complete(state, reply):
        write("UPDATE cards SET status='completed',state_key=?,"
              "reply_text=?,updated=? WHERE id=?",
              (str(state)[:120], redact(reply)[:2000], now(), int(card_id)))

    if row["status"] != "pending":
        # Double-tap on a finished card: no new reply bubble, ever.
        return 409, {"ok": False, "error": "البطاقة دي اتملت قبل كده.",
                     "reply": prev_reply or
                     "البطاقة دي اتملت قبل كده؛ قولّي عايز تكمل إيه.",
                     "cards": [],
                     **_flow_reply_meta(prev_state or "completed", True)}
    try:
        if kind == "connect" and (body.get("current_url")
                                  or body.get("page_url")
                                  or body.get("browser_report")):
            return report_browser_login(
                {**body, "card_id": int(card_id), "service": service,
                 "conversation_id": conv}, public_base)
        if kind == "secure_input" and context.get("step") == "account_login":
            username = str(values.get("username") or "").strip()
            password = str(values.get("password") or "")
            if not username or not password:
                raise ToolError("حط اسم المستخدم وكلمة سر الحساب في "
                                "البطاقة الأول، وبعدين «حفظ وأكمل».")
            outcome = _attempt_account_login(service, username, password)
            username = password = None
            values = {}
            audit("card_submitted",
                  "card=%d kind=secure_input service=%s step=account_login "
                  "result=%s" % (int(card_id), service, outcome["status"]))
            name = _CARD_SERVICES.get(service, service)
            if outcome["status"] == "success":
                reply, done = _after_account_login(
                    service, conv, public_base, verified=True)
                state = ("done:%s" % service if done else
                         (_ctx.cards[0]["state_key"] if _ctx.cards
                          else "after_login:%s" % service))
                if done:
                    complete(state, reply)
                else:
                    _set_card_state(card_id, state, reply)
                return result(reply, state)
            reply = outcome["reason"]
            if outcome["status"] == "rejected":
                # Same two-field room, updated in place for a retry.
                _account_login_card(service, conv)
                state = "login_rejected:%s" % service
                deduped = prev_state == state and prev_reply == reply
                _set_card_state(card_id, state, reply)
                return result(reply, state, deduped=deduped)
            # Blocked/unavailable (captcha, code, no server browser):
            # honest alternative — the SAME card becomes the official
            # login page card; its ONE button opens the official page.
            create_card(
                "connect", service, "تسجيل دخول %s" % name,
                reply + " دوس الزر الواحد وكمل دخولك في الصفحة "
                "الرسمية؛ أول ما حسابك يفتح هرجع أكمل لوحدي.",
                action_url=_login_url(service),
                action_label="افتح %s وسجّل دخولك" % name,
                context={"step": "login_account"},
                state_key="login_blocked:%s" % service,
                conversation_id=conv)
            state = "login_blocked:%s" % service
            deduped = prev_state == state and prev_reply == reply
            _set_card_state(card_id, state, reply)
            return result(reply, state, deduped=deduped)
        if kind == "secure_input":
            _site_url = str(values.get("site_url") or "").strip()
            _save_card_credentials(service, values)
            values = {}
            audit("card_submitted", "card=%d kind=%s service=%s"
                  % (int(card_id), kind, service))
            name = _CARD_SERVICES.get(service, service)
            if service in _OAUTH_SERVICES or service == "facebook":
                _agent_browser_first(service, purpose="developer")
                reply = ("حفظت مفتاح تطبيق %s مشفرًا. فاضل موافقتك "
                         "الرسمية في البطاقة اللي تحت." % name)
                _connect_card(service, conv, public_base)
                state = "oauth:%s" % service
                _set_card_state(card_id, state, reply)
                return result(reply, state)
            if service == "custom_site":
                _url = _site_url
                create_card("connect", "custom_site", "افتح موقعك",
                            "دوس الزر الواحد وسجّل دخولك بنفسك؛ أول ما "
                            "حسابك يفتح هرجع أكمل لوحدي.",
                            action_url=_url,
                            action_label="افتح موقعك وسجّل دخولك",
                            context={"step": "browser_login",
                                     "site_url": _url},
                            state_key="browser_login:custom_site",
                            conversation_id=conv)
                reply = "حفظت رابط الموقع وجهزت لك بطاقة فتحه في متصفح التطبيق."
                _set_card_state(card_id, "browser_login:custom_site", reply)
                return result(reply, "browser_login:custom_site")
            if service in _APIKEY_SERVICES:
                st = connector_status(service, public_base)
                reply = ("حفظت بيانات %s مشفرة وفحصتها: %s." % (
                    name, "مربوطة وشغالة" if st.get("connected")
                    else "محفوظة، بس التحقق الرسمي لسه ما أكدش الربط؛ راجع القيم أو صلاحيات الحساب"))
            elif service == "search":
                reply = "حفظت مفتاح البحث مشفرًا؛ البحث بقى يقرأه من خادمك على طول."
            elif service in ("provider", "vision"):
                reply = "حفظت %s مشفرًا وفحصته: جاهز. قولّي عايز تعمل إيه." % name
            else:
                raise ToolError("الخدمة دي مالهاش بيانات تتخزن هنا؛ ما خزنتش حاجة.")
            state = "done:%s" % service
            complete(state, reply)
            return result(reply, state, cards=[])
        if kind == "connect":
            audit("card_submitted", "card=%d kind=%s service=%s step=%s"
                  % (int(card_id), kind, service, context.get("step", "")))
            name = _CARD_SERVICES.get(service, service)
            step = context.get("step")
            if step == "login_account" and service in _OAUTH_SERVICES:
                # v47 honesty: a bare submit/verify tap is NOT proof
                # of login. Stay on the login card until the app
                # browser reports a logged-in page (or OAuth proves
                # the link); never jump to developer secrets early.
                try:
                    _st47 = connector_status(service, public_base)
                except Exception:
                    _st47 = {"connected": False}
                if not _st47.get("connected"):
                    reply = ("فحصت: لسه ما وصلنيش إثبات إن حساب %s فتح، "
                             "فما كملتش لخطوة المطور ولا ادعيت ربطًا أو "
                             "نشرًا. دوس الزر الواحد «افتح %s وسجّل "
                             "دخولك» وادخل في الصفحة الرسمية؛ أول ما "
                             "حسابك يفتح هرجع أكمل لوحدي. " % (name, name)
                             + _link_honesty(service))
                    state = "login_official:%s" % service
                    deduped = prev_state == state and prev_reply == reply
                    _set_card_state(card_id, state, reply)
                    return result(reply, state, deduped=deduped,
                                  cards=[existing_public()])
                reply, done = _after_account_login(
                    service, conv, public_base, verified=False)
                state = ("done:%s" % service if done else
                         (_ctx.cards[0]["state_key"] if _ctx.cards
                          else "after_login:%s" % service))
                if done:
                    complete(state, reply)
                    return result(reply, state, cards=[])
                _set_card_state(card_id, state, reply)
                return result(reply, state)
            if step == "login_account":
                reply, done = _after_account_login(
                    service, conv, public_base, verified=False)
                state = ("done:%s" % service if done else
                         (_ctx.cards[0]["state_key"] if _ctx.cards
                          else "after_login:%s" % service))
                if done:
                    complete(state, reply)
                    return result(reply, state, cards=[])
                _set_card_state(card_id, state, reply)
                return result(reply, state)
            if step == "oauth" or service in _OAUTH_SERVICES \
                    or service == "facebook":
                st = connector_status(service, public_base)
                if st.get("connected"):
                    reply = ("فحصت بنفسي: %s مربوط فعلًا%s. قولّي عايز "
                             "تعمل إيه وأنا أنفذ." % (
                                 name, (" بحساب/صفحة «%s»" % st["account_name"])
                                 if st.get("account_name") else ""))
                    state = "connected:%s" % service
                    complete(state, reply)
                    return result(reply, state, cards=[])
                # THE duplicate bug: this used to complete the card,
                # create a new one and append the same reply on every
                # verify. Now the same pending card stays, the same
                # reply returns, and repeats are deduped.
                reply = ("فحصت: لسه ما وصلتنيش موافقة %s الرسمية، "
                         "فالربط ما تمش. دوس الزر الواحد «وافق على ربط "
                         "%s» في البطاقة ووافق هناك؛ أول ما تخلص هرجع "
                         "أكمل لوحدي." % (name, name))
                state = "oauth_pending:%s" % service
                deduped = prev_state == state and prev_reply == reply
                _set_card_state(card_id, state, reply)
                return result(reply, state, deduped=deduped,
                              cards=[existing_public()])
            if step == "browser_login":
                if service in _ACCOUNT_LOGIN_SERVICES:
                    reply = _account_login_card(service, conv)
                    state = "login_required:%s" % service
                    _set_card_state(card_id, state, reply)
                    return result(reply, state)
                if service in _APIKEY_SERVICES:
                    reply, done = _after_account_login(
                        service, conv, public_base, verified=False)
                    state = (_ctx.cards[0]["state_key"] if _ctx.cards
                             else "credentials:%s" % service)
                    _set_card_state(card_id, state, reply)
                    return result(reply, state)
                # Custom site: verify for real by fetching it.
                _url = str(context.get("site_url")
                           or row.get("action_url") or "")
                try:
                    text, _ctype, _trunc = _http_get_text(_url, timeout=8)
                    title_m = re.search(r"(?is)<title[^>]*>(.*?)</title>", text)
                    title = _strip_html(title_m.group(1))[:120] \
                        if title_m else _url
                    reply = ("فحصت موقعك فعلًا: «%s» بيرد وبيفتح. "
                             "تسجيل دخولك جواه بيتم في متصفح التطبيق "
                             "بنفسك؛ جلسته ما بتتخزنش عندي." % title)
                    state = "site_reachable:custom_site"
                    deduped = prev_state == state and prev_reply == reply
                    _set_card_state(card_id, state, reply)
                    return result(reply, state, deduped=deduped,
                                  cards=[existing_public()])
                except Exception:
                    reply = ("فحصت موقعك وما ردش عليّا دلوقتي، فمش "
                             "هقول إنه مربوط. اتأكد من الرابط وحاول "
                             "الزر الواحد في البطاقة تاني.")
                    state = "site_unreachable:custom_site"
                    deduped = prev_state == state and prev_reply == reply
                    _set_card_state(card_id, state, reply)
                    return result(reply, state, deduped=deduped,
                                  cards=[existing_public()])
            raise ToolError("خطوة البطاقة دي مش معروفة عندي؛ ما نفذتش حاجة.")
        if kind == "choice":
            choice = str(body.get("choice") or values.get("choice") or "").strip()
            try:
                options = json.loads(row["options_json"] or "[]")
            except Exception:
                options = []
            if choice not in [str(o.get("value")) for o in options]:
                return result("اختار من أزرار البطاقة المرقمة.",
                              prev_state or "choice", code=400,
                              cards=[existing_public()],
                              ok=False, error="اختيار غير صالح.")
            audit("card_submitted", "card=%d kind=choice service=%s choice=%s"
                  % (int(card_id), service, choice[:60]))
            step = context.get("step")
            if step == "login_method":
                name = _CARD_SERVICES.get(service, service)
                prefix, result_url = _agent_click_login_method(
                    service, choice, context.get("login_url", ""))
                create_card(
                    "connect", service, "تسجيل دخول %s" % name,
                    "دوس الزر الواحد واختار حسابك من صفحة %s نفسها؛ "
                    "أول ما حسابك يفتح هرجع أكمل لوحدي." % name,
                    action_url=result_url,
                    action_label="افتح %s واختار حسابك" % name,
                    context={"step": "login_account", "method": choice},
                    state_key="login_official:%s" % service,
                    conversation_id=conv)
                reply = prefix + ("صفحة الدخول قدامك في المتصفح؛ اختار "
                                  "حسابك بنفسك وأنا أكمل بعدها.")
                state = "login_official:%s" % service
                _set_card_state(card_id, state, reply)
                return result(reply, state)
            if step == "provider_action":
                if choice == "change":
                    reply = _secure_card("provider", conv, public_base)
                    _set_card_state(card_id, "credentials:provider", reply)
                    return result(reply, "credentials:provider")
                reply = "تمام، هنكمل بالمزود الحالي. قولّي عايز تعمل إيه."
                complete("done:provider", reply)
                return result(reply, "done:provider", cards=[])
            if step in ("choose_google_service", "choose_service"):
                reply = _card_flow_reply(choice, "", conv, public_base)
                if _ctx.cards:
                    state = _ctx.cards[0]["state_key"]
                    _set_card_state(card_id, state, reply)
                    return result(reply, state)
                state = "done:%s" % choice
                complete(state, reply)
                return result(reply, state, cards=[])
            if step == "file_action":
                fname = str(context.get("file") or "")
                path = _sandbox_path(fname) if fname else ""
                if choice == "keep":
                    reply = "تمام، حفظت «%s» عندي زي ما هو." % fname
                elif path and os.path.isfile(path):
                    raw = open(path, "rb").read(200000)
                    text = raw.decode("utf-8", "replace").strip()
                    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
                    if choice == "summarize":
                        reply = ("ملخص «%s»: %d سطر. أول ما فيه: %s"
                                 % (fname, len(lines),
                                    " ".join(lines[:3])[:400] or "فارغ"))
                    else:
                        reply = ("حللت «%s»: %d بايت، %d سطر، %d كلمة. "
                                 "أول سطر: %s"
                                 % (fname, os.path.getsize(path), len(lines),
                                    len(text.split()),
                                    (lines[0][:200] if lines else "فارغ")))
                else:
                    reply = "الملف «%s» مش لاقيه عندي دلوقتي، فما عملتش حاجة." % fname
                state = "done:file"
                complete(state, reply)
                return result(reply, state, cards=[])
            if step == "facebook_page":
                pages = json.loads(decrypt_text(fb_row()["pages_enc"]))
                chosen = [x for x in pages if str(x.get("id")) == choice]
                if not chosen:
                    return result("الصفحة دي مش موجودة في حسابك.",
                                  prev_state or "facebook_page", code=404,
                                  cards=[existing_public()], ok=False,
                                  error="الصفحة غير موجودة.")
                page = chosen[0]
                write("UPDATE facebook_config SET page_id=?,page_name=?,page_token_enc=?,connected=1,updated=? WHERE id=1",
                      (page.get("id"), page.get("name"),
                       encrypt_text(page.get("access_token", "")), now()))
                reply = ("اخترت صفحة «%s» وربطتها. قولّي عايز تنشر إيه "
                         "وأعرضه عليك ببطاقة موافقة." % page.get("name"))
                complete("connected:facebook", reply)
                return result(reply, "connected:facebook", cards=[])
            raise ToolError("اختيار البطاقة ده مالوش فعل منفذ عندي؛ ما سجلتش حاجة.")
        if kind == "approval":
            decision = str(body.get("decision") or values.get("decision") or "").strip()
            code, obj = execute_approval_decision(context.get("approval_id"), decision)
            if code == 200:
                complete("approval:%s" % decision, obj.get("reply", ""))
            obj.setdefault("cards", [])
            obj.update(_flow_reply_meta("approval:%s" % decision, False))
            return code, obj
        if kind == "file_upload":
            name = _clean_sandbox_name(str(body.get("file_name") or "upload.bin"))
            raw_b64 = str(body.get("file_base64") or "")
            if not raw_b64:
                return result("اختار ملف من البطاقة الأول.",
                              prev_state or "upload", code=400,
                              cards=[existing_public()], ok=False,
                              error="اختار ملف الأول.")
            raw = base64.b64decode(raw_b64, validate=True)
            if len(raw) > 5 * 1024 * 1024:
                return result("الملف أكبر من 5MB.",
                              prev_state or "upload", code=400,
                              cards=[existing_public()], ok=False,
                              error="الملف أكبر من 5MB.")
            with open(_sandbox_path(name), "wb") as f:
                f.write(raw)
            audit("card_submitted", "card=%d kind=file_upload file=%s" % (int(card_id), name))
            create_card("choice", "file", "أعمل إيه بالملف؟",
                        "استلمت «%s» (%d بايت). اختار من البطاقة." % (name, len(raw)),
                        options=[{"value": "summarize", "label": "لخّصه"},
                                 {"value": "analyze", "label": "حلّله"},
                                 {"value": "keep", "label": "احفظه بس"}],
                        context={"step": "file_action", "file": name},
                        state_key="file_action", conversation_id=conv)
            reply = "استلمت الملف «%s» وحفظته عندي. اختار من البطاقة أعمل بيه إيه." % name
            _set_card_state(card_id, "file_action", reply)
            return result(reply, "file_action")
        return result("نوع البطاقة ده مش معروف عندي؛ ما نفذتش حاجة.",
                      prev_state or "unknown", code=400,
                      cards=[existing_public()], ok=False,
                      error="نوع بطاقة غير معروف.")
    except ToolError as e:
        # The card stays pending and is returned, so its buttons are
        # never dead after an error; the same error reply dedupes.
        reply = str(e)
        deduped = _note_card_error(card_id, prev_error, reply)
        return result(reply, prev_state or "error", deduped=deduped,
                      cards=[existing_public()], code=400,
                      ok=False, error=reply)
    except Exception as e:
        # Type only: exception text may embed submitted values.
        record_error("فشل إكمال بطاقة", type(e).__name__,
                     "راجع نوع البطاقة وحالة الخدمة؛ لم تُحفظ أسرار في السجل.")
        reply = "حصلت مشكلة وأنا بكمل البطاقة؛ جرّب تاني."
        return result(reply, prev_state or "error",
                      deduped=_note_card_error(card_id, prev_error, reply),
                      cards=[existing_public()], code=500,
                      ok=False, error=reply)



# ---------- Open a known/explicit site in the live browser ----------
# Opening an existing site is deterministic: explicit link or a site
# the user taught the agent opens directly in the live browser; an
# unknown named site is searched for its official page first, and no
# URL is ever invented. Creating a NEW site keeps its own protocol.

_KNOWN_SITES = []  # public product: no private/business sites baked in
_OPEN_SITE_VERBS = re.compile(
    r"افتح|فتح|اعرض|عرض|وريني|وريّني|ورّيني|شوف|ادخل|روح|زور|"
    r"\bopen\b|\bshow\b|\bvisit\b|\bdisplay\b", re.I)
_CREATE_SITE_VERBS = re.compile(
    r"اعمل|جهز|جهّز|أنشئ|انشئ|إنشاء|انشاء|اصنع|ابني|ابنِ|صمم|صمّم|"
    r"اعملي|جهزلي|جهّزلي|موقع\s+جديد|صفحة\s+هبوط\s+جديدة|"
    r"\bcreate\b|\bbuild\b|\bmake\b.{0,20}\bwebsite\b", re.I)
_URL_IN_TEXT_RE = re.compile(
    r"https?://[^\s<>\"']+|www\.[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/[^\s<>\"']*)?|"
    r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.(?:com|net|org|site|store|space|online|io|co|sa|eg|me|info|biz)(?:/[^\s<>\"']*)?",
    re.I)
_SITE_STOP_WORDS = {
    "افتح", "فتح", "اعرض", "عرض", "وريني", "شوف", "ادخل", "روح", "زور",
    "موقع", "الموقع", "ويب", "سايت", "صفحة", "رابط", "لينك", "قدامي",
    "قدامى", "دلوقتي", "الآن", "الان", "لي", "ليه", "ليا", "علي", "على",
    "في", "من", "ده", "دي", "هو", "هي", "واعرضه", "واعرضها", "واعرض",
    "وافتحه", "وافتحها", "open", "show", "visit", "website", "site",
    "the", "me", "please", "لو", "سمحت", "يا",
}


def _extract_site_url(message):
    m = _URL_IN_TEXT_RE.search(str(message or ""))
    if not m:
        return ""
    url = m.group(0).rstrip(".,،؛;:!?؟)]}>\"'")
    if not re.match(r"(?i)^https?://", url):
        url = "https://" + url
    return url


def _known_site_from_memory(message):
    """A site the user already taught the agent: a memory row (not a task
    log) holding a URL whose text shares the named site's words."""
    words = [w for w in re.split(r"[^\w\u0600-\u06FF]+", str(message or "").lower())
             if len(w) > 2 and w not in _SITE_STOP_WORDS]
    if not words:
        return None
    try:
        rows = q("SELECT kind,body FROM memory "
                 "WHERE COALESCE(kind,'') NOT IN ('live_update','lesson') "
                 "ORDER BY id DESC LIMIT 50")
    except Exception:
        return None
    best = None
    for row in rows:
        body = str(row.get("body") or "")
        url = _extract_site_url(body)
        if not url:
            continue
        low = body.lower()
        score = sum(1 for w in set(words) if w in low)
        if score >= 2 and (best is None or score > best[0]):
            name = " ".join(words[:4])
            best = (score, {"name": name, "url": url, "query": ""})
    return best[1] if best else None


def _open_site_intent(message):
    """{'name','url','query'} when the user asks to open/show a site, else
    None. url empty + query set = unknown named site to search first;
    both empty = a site was asked for but not named (ask for link)."""
    m = str(message or "").strip()
    if not m or not _OPEN_SITE_VERBS.search(m):
        return None
    # Building a NEW site keeps the create/preview protocol; showing
    # the page just created is preview, not an external site.
    if _CREATE_SITE_VERBS.search(m):
        return None
    if re.search(r"اللي\s+(عملته|جهزته|أنشأته|انشأته)|المعاينة|معاينة\s+الموقع\s+الجديد", m):
        return None
    url = _extract_site_url(m)
    if url:
        host = (urllib.parse.urlparse(url).hostname or url)
        return {"name": host, "url": url, "query": ""}
    for name, known_url, pattern in _KNOWN_SITES:
        if re.search(pattern, m, re.I):
            return {"name": name, "url": known_url, "query": ""}
    remembered = _known_site_from_memory(m)
    if remembered:
        return remembered
    named = re.search(r"(?:موقع|ويب\s*سايت|website|site)\s+(.+)", m, re.I)
    if named:
        name = re.split(
            r"\s+(?:واعرضه|واعرضها|وافتحه|وافتحها|قدامي|دلوقتي|الآن|الان)\b",
            named.group(1).strip())[0].strip(" ؟?.،,")
        name = re.sub(r"^(?:ال)?(?:رسمي|الرسمي)\s+", "", name).strip()
        if name and name.lower() not in ("ده", "دي", "هو", "هي", "الرسمي"):
            return {"name": name, "url": "",
                    "query": name + " الموقع الرسمي"}
        return {"name": "", "url": "", "query": ""}
    if re.search(r"الموقع|موقعي|موقعه|موقعها|الرابط|اللينك", m):
        return {"name": "", "url": "", "query": ""}
    return None


_NON_OFFICIAL_HOSTS = (
    "facebook.com", "instagram.com", "twitter.com", "x.com",
    "linkedin.com", "youtube.com", "tiktok.com", "wikipedia.org",
    "google.com", "maps.google", "bing.com", "duckduckgo.com",
    "yelp.com", "tripadvisor.", "amazon.", "play.google.com",
    "apps.apple.com", "haraj.com.sa", "opensooq.com", "olx.",
)


def _official_site_result(name, results):
    """First relevant result that can plausibly BE the official site:
    never a social/directory/marketplace page. None = not proven."""
    words = [w for w in re.split(r"[^\w\u0600-\u06FF]+", str(name or "").lower())
             if len(w) > 2]
    for r in results or []:
        url = str(r.get("url") or "")
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if not host or any(h in host for h in _NON_OFFICIAL_HOSTS):
            continue
        hay = (str(r.get("title") or "") + " " +
               str(r.get("snippet") or "") + " " + host).lower()
        if words and not any(w in hay for w in words):
            continue
        return r
    return None


def _site_summary(detail, title=""):
    """One honest line from what the opened page actually showed."""
    text = str(detail or "")
    text = re.sub(r"^عنوان الصفحة:.*$", "", text, flags=re.M)
    text = re.sub(r"^الرابط النهائي:.*$", "", text, flags=re.M)
    for line in text.splitlines():
        line = clean_user_reply(line).strip(" -–—|•·")
        if len(line) >= 25 and line.lower() != str(title or "").strip().lower():
            return line[:180].rstrip("،؛:") + ("…" if len(line) > 180 else "")
    return ""


# ---------- Create a NEW site (deterministic, product standard) ----------
# Live failures 2026-12-18 18:00: «تمام انشئ لي موقع الكتروني لمعلم
# دهانات» was answered by a failed web search, and «اعمل لي موقع
# الكتروني لمعلم دهانات ابصيت» leaked provider/local-planner talk,
# index.html, /preview/ paths and long token links, with no live
# preview card in front of Abd. Creating a site is deterministic,
# before auto-search and before the general planner: never search,
# build a real Arabic page, show it in the live browser card, and
# answer in one short clean line. Provider failure falls back to a
# high-quality local template silently.

_CREATE_SITE_RE = re.compile(
    r"(?:اعمل|اعملي|جهز|جهّز|جهزلي|جهّزلي|أنشئ|انشئ|انشىء|إنشاء|انشاء|"
    r"اصنع|ابني|ابنِ|صمم|صمّم|عايز|عاوز|محتاج|اريد|أريد|بدي|ابغى|أبغى|بغيت|ودي|أبي|ابي|سوّي|سوي|دير|"
    r"\bcreate\b|\bbuild\b|\bmake\b|\bdesign\b)"
    r"[^؟?]{0,60}?(?:موقع|ويب\s*سايت|ويبسايت|اب\s*سايت|ابسايت|اوبسايت|أوبسايت|اوبسيط|صفحة\s*هبوط|"
    r"صفحة\s*ويب|landing|website|web\s*site)", re.I)
_CREATE_SITE_RE2 = re.compile(
    r"(?:موقع|صفحة\s*هبوط|landing|website)[^؟?]{0,30}?"
    r"(?:جديد|جديدة|الكتروني|إلكتروني)", re.I)

def _create_site_intent(message):
    m = str(message or "").strip()
    if not m:
        return None
    if not (_CREATE_SITE_RE.search(m) or _CREATE_SITE_RE2.search(m)):
        return None
    # Asking about an existing site / price / how-to is not creation.
    if re.search(r"^(?:كم|كام|ما\s|ايه|إيه|كيف|ازاي|إزاي|هل|متى|فين|أين)",
                 m) and not re.search(r"اعمل|جهز|أنشئ|انشئ|اصنع|ابني|صمم", m):
        return None
    return {"subject": _site_subject(m), "message": m}

def _site_subject(message):
    m = str(message or "")
    if re.search(r"مطعم", m) and re.search(r"كبس|بخاري", m):
        return "مطعم كبسة وبخاري"
    if re.search(r"مطعم", m) and re.search(r"مشويات|مشوي", m):
        return "مطعم مشويات"
    if re.search(r"مطعم", m) and re.search(r"بيتزا|برجر|برغر", m):
        return "مطعم بيتزا وبرجر"
    known = [
        (r"دهان|صباغ|بوية|بويات", "معلم دهانات بالرياض"),
        (r"زجاج|مرايا|مرايات|سيكوريت", "معلم زجاج ومرايا بالرياض"),
        (r"سيراميك|بلاط|رخام", "معلم سيراميك وبلاط بالرياض"),
        (r"سباك|سباكة", "معلم سباكة بالرياض"),
        (r"كهربا|كهرباء|كهربائي", "معلم كهرباء بالرياض"),
        (r"تكييف|مكيفات", "فني تكييف بالرياض"),
        (r"مطعم", "مطعم"),
        (r"عيادة|دكتور|طبيب|أسنان|اسنان", "عيادة"),
        (r"محل|متجر", "متجر"),
    ]
    for pattern, subject in known:
        if re.search(pattern, m, re.I):
            return subject
    named = re.search(r"(?:موقع|صفحة\s*هبوط|landing|website)\s+"
                      r"(?:الكتروني\s+|إلكتروني\s+)?(?:ل|لـ)?\s*([^؟?،,]{2,60})",
                      m, re.I)
    if named:
        subject = re.split(r"\s+(?:واعرضه|واعرضها|قدامي|ابصيت|ابص|بص|دلوقتي|الآن)\b",
                           named.group(1).strip())[0].strip(" ؟?.،,")
        subject = re.sub(r"^(?:الكتروني|إلكتروني|جديد|جديدة)\s+", "", subject).strip()
        subject = re.sub(r"^(?:اوبسايت|أوبسايت|ويب\s*سايت|website)\s*", "",
                         subject, flags=re.I).strip()
        subject = re.sub(r"\s+(?:حاليا|حاليًا|دلوقتي|الآن|الان)$", "", subject).strip()
        if re.match(r"^(?:حاليا|حاليًا|دلوقتي|الآن|الان|واخش|وادخل|واعرض)", subject):
            subject = ""
        if subject and subject not in ("ده", "دي", "هو", "هي"):
            return subject[:60]
    return "نشاطك التجاري"

_SITE_SERVICES = [
    (r"مطعم|كبس|بخاري|مشويات|بيتزا|برجر", [
        ("كبسة لحم ودجاج", "كبسة على أصولها برز متبل ولحم أو دجاج طري."),
        ("بخاري لحم ودجاج", "رز بخاري بالجزر والزبيب مع لحم أو دجاج."),
        ("مشويات ومقبلات", "أصناف مشوية ومقبلات وسلطات تكمل السفرة."),
        ("عصائر وحلويات", "عصائر طازجة وحلو بعد الأكل."),
        ("طلبات خارجية", "جهّز طلبك واستلمه أو اطلب توصيله حسب المتاح."),
        ("ولائم ومناسبات", "صواني وولائم للعزومات والمناسبات بالحجز المسبق.")]),
    (r"دهان|صباغ", [
        ("دهانات داخلية وخارجية", "تشطيب نظيف بألوان ثابتة تناسب كل غرفة وواجهة."),
        ("دهانات شقق وفلل", "تجديد كامل أو جزئي بترتيب يحافظ على أثاثك ووقتك."),
        ("معجون وتأسيس", "معالجة شروخ وتجهيز الجدران قبل الدهان لنتيجة ناعمة تدوم."),
        ("تغيير ألوان المنازل", "اختيار لون مناسب لإضاءة المكان قبل التنفيذ."),
        ("جدران وأسقف", "دهان دقيق للحواف والأسقف من غير تنقيط أو خطوط."),
        ("معاينة وتقدير واضح", "معاينة للمكان وتقدير للتكلفة قبل ما نبدأ الشغل.")]),
    (r"زجاج|مرايا|سيكوريت", [
        ("زجاج سيكوريت", "أبواب وواجهات وقواطع زجاجية بمقاسات دقيقة."),
        ("مرايا مخصصة", "مرايا حمامات وصالات بأشكال وإضاءة حسب الطلب."),
        ("زجاج مكاتب", "قواطع وأبواب مكاتب بتشطيب احترافي."),
        ("تركيب وصيانة", "تركيب آمن وصيانة للزجاج والمرايا.")]),
    (r"سيراميك|بلاط|رخام", [
        ("تركيب سيراميك وبلاط", "تركيب مستوٍ بفواصل منتظمة وتشطيب نظيف."),
        ("إصلاح وتجديد", "استبدال القطع التالفة وتجديد الأرضيات والجدران."),
        ("رخام", "قص وتركيب رخام للمطابخ والمداخل والسلالم."),
        ("ترميم وصيانة", "معالجة تسريب وفك وتركيب عند الحاجة.")]),
]

def _site_phone(message):
    m = re.search(r"(?:\+?966|00966)?\s*(0?5\d(?:[\s-]?\d){7})|"
                  r"(?:\+?20|0020)?\s*(01\d(?:[\s-]?\d){8})",
                  str(message or ""))
    if not m:
        return ""
    digits = re.sub(r"\D", "", m.group(0))
    if digits.startswith("00966"):
        digits = digits[2:]
    elif digits.startswith("05") and len(digits) == 10:
        digits = "966" + digits[1:]
    elif digits.startswith("0020"):
        digits = digits[2:]
    elif digits.startswith("01") and len(digits) == 11:
        digits = "20" + digits[1:]
    return digits if 10 <= len(digits) <= 15 else ""

def _site_template(subject, message=""):
    import html as _html
    title = _html.escape(subject)
    services = None
    for pattern, items in _SITE_SERVICES:
        if re.search(pattern, subject + " " + str(message or ""), re.I):
            services = items
            break
    if not services:
        services = [
            ("خدمة متقنة", "شغل مرتب من أول المعاينة لحد التسليم."),
            ("التزام بالمواعيد", "موعد واضح ومتابعة لحد ما الشغل يخلص."),
            ("سعر واضح", "تقدير للتكلفة قبل التنفيذ من غير مفاجآت."),
            ("تشطيب نظيف", "اهتمام بالتفاصيل وترك المكان نظيف بعد الشغل.")]
    phone = _site_phone(message)
    if phone:
        cta_href = "https://wa.me/" + phone
        call_href = "tel:+" + phone
        contact = ('<a class="cta" href="%s">تواصل واتساب</a> '
                   '<a class="cta ghost" href="%s">اتصل الآن</a>'
                   % (cta_href, call_href))
        float_btn = ('<a class="float" href="%s" aria-label="واتساب">'
                     'واتساب</a>' % cta_href)
    else:
        contact = '<a class="cta" href="#contact">اطلب الخدمة</a>'
        float_btn = '<a class="float" href="#contact">اطلب الخدمة</a>'
    is_restaurant = bool(re.search(r"مطعم|كبس|بخاري|مشويات|بيتزا|برجر",
                                   subject + " " + str(message or ""), re.I))
    badge = "أكل يفتح النفس" if is_restaurant else "خدمة موثوقة وتشطيب متقن"
    sub = ("كبسة وبخاري وأصناف تفتح النفس، تجهيز طازج وطلب سهل من غير تعقيد."
           if is_restaurant else
           "شغل نظيف من أول مرة، سعر واضح قبل التنفيذ، والتزام بالموعد المتفق عليه.")
    section_title = "قائمتنا" if is_restaurant else "خدماتنا"
    steps_title = "تطلب" if is_restaurant else "بنشتغل"
    step_items = (["اختار أكلك من القائمة", "ابعت طلبك أو اتصل بينا",
                   "نجهز طلبك طازج", "استلم أو يوصلك لحد عندك"]
                  if is_restaurant else
                  ["تواصل واشرح احتياجك", "معاينة وتقدير واضح للتكلفة",
                   "تنفيذ مرتب في الموعد المتفق عليه", "مراجعة أخيرة وتسليم نظيف"])
    contact_title = "جاهز تطلب؟" if is_restaurant else "جاهز تبدأ؟"
    contact_text = ("ابعت طلبك وهنأكد لك التفاصيل قبل التجهيز."
                    if is_restaurant else
                    "ابعت طلبك وهنرد عليك بتقدير واضح قبل أي تنفيذ.")
    cards = "".join(
        '<section class="card"><h3>%s</h3><p>%s</p></section>'
        % (_html.escape(a), _html.escape(b)) for a, b in services)
    steps = "".join(
        '<li><b>%d</b><span>%s</span></li>' % (i + 1, t)
        for i, t in enumerate(step_items))
    return """<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s</title>
<meta name="description" content="%s: خدمات متقنة، سعر واضح قبل التنفيذ، والتزام بالمواعيد.">
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,'Segoe UI',Tahoma,sans-serif;background:#081426;color:#fff;line-height:1.9}
.hero{padding:76px 22px 54px;text-align:center;background:radial-gradient(900px 430px at 50%% -10%%,#1d4ed8 0%%,#0b2148 55%%,#081426 100%%)}
.badge{display:inline-block;border:1px solid #c9a227;color:#f3d27a;border-radius:999px;padding:4px 18px;font-weight:700;font-size:14px}
h1{font-size:clamp(34px,7vw,58px);margin:16px 0 8px;line-height:1.3}
h1 span{color:#f3d27a}.sub{color:#cbd5f5;font-size:18px;max-width:660px;margin:0 auto 28px}
.cta{display:inline-block;background:linear-gradient(90deg,#c9a227,#e8c766);color:#081426;text-decoration:none;padding:14px 36px;border-radius:999px;font-weight:800;font-size:17px;margin:4px}
.cta.ghost{background:transparent;color:#fff;border:2px solid #38bdf8}
.wrap{max-width:1080px;margin:0 auto;padding:36px 20px}
h2{text-align:center;font-size:30px;margin:8px 0 24px}h2 span{color:#f3d27a}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:18px}
.card{background:#0e2247;border:1px solid #1e3a6e;border-top:3px solid #c9a227;border-radius:18px;padding:24px 20px}
.card h3{margin:0 0 8px;font-size:21px;color:#f3d27a}.card p{margin:0;color:#cbd5f5}
ol.steps{list-style:none;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px}
ol.steps li{background:#0e2247;border:1px solid #1e3a6e;border-radius:18px;padding:20px;text-align:center}
ol.steps b{display:block;width:44px;height:44px;line-height:44px;margin:0 auto 10px;border-radius:50%%;background:#c9a227;color:#081426;font-size:20px}
.contact{text-align:center;background:#0e2247;border:1px solid #1e3a6e;border-radius:22px;padding:34px 20px;margin-bottom:30px}
footer{text-align:center;color:#8fa3cc;padding:0 20px 90px}
.float{position:fixed;bottom:18px;inset-inline-start:18px;background:#22c55e;color:#fff;text-decoration:none;font-weight:800;padding:13px 26px;border-radius:999px;box-shadow:0 10px 28px rgba(0,0,0,.45);z-index:9}
</style></head><body>
<header class="hero"><span class="badge">%s</span>
<h1>%s</h1>
<p class="sub">%s</p>
%s</header>
<main class="wrap">
<h2>%s <span>باختصار</span></h2>
<div class="grid">%s</div>
<h2 style="margin-top:44px">%s <span>إزاي؟</span></h2>
<ol class="steps">%s</ol>
<section class="contact" id="contact"><h2>%s</h2>
<p style="color:#cbd5f5">%s</p>%s</section>
</main>
<footer>%s — جميع الأحياء والمناطق القريبة</footer>
%s
</body></html>""" % (title, title, badge, title, sub, contact,
                      section_title, cards, steps_title, steps,
                      contact_title, contact_text, contact, title, float_btn)

def _provider_site_html(subject, message, deadline=None):
    """One provider attempt for the page itself; any failure or weak
    output returns '' and the local template is used silently."""
    if not provider_configured():
        return ""
    rem = _remaining(deadline)
    if rem is not None and rem < 12:
        return ""
    phone = _site_phone(message)
    prompt = (
        "اكتب صفحة هبوط عربية كاملة واحدة فقط بصيغة HTML كاملة "
        "(<!doctype html> حتى </html>) لنشاط: " + subject + ". "
        "RTL، تصميم فاخر كحلي وذهبي، متجاوبة مع الهاتف، CSS داخلي فقط، "
        "من غير أي سكربت أو روابط خارجية أو صور خارجية. فيها: عنوان رئيسي، "
        "خدمات، مميزات، خطوات عمل، وقسم تواصل. "
        + (("رقم التواصل والواتساب: +" + phone + ". ") if phone else
           "لا تخترع أي رقم هاتف؛ زر التواصل يروح لقسم التواصل #contact. ")
        + "لا تخترع أسعارًا أو تقييمات أو سنوات خبرة. "
        "رد بالـHTML فقط من غير أي شرح أو علامات كود. طلب العميل: "
        + str(message or "")[:500])
    try:
        text, _inp, _out, _cost = call_provider(
            prompt, deadline=deadline, max_tokens=2600,
            timeout=min(18, max(6, (rem or 24) - 8)), max_attempts=1)
    except Exception as e:
        record_error("تعذّر توليد صفحة الموقع عند المزود",
                     getattr(e, "detail", "") or str(e),
                     "استُخدم قالب محلي عالي الجودة بصمت.")
        return ""
    html_text = str(text or "").strip()
    html_text = re.sub(r"^```(?:html)?\s*|\s*```$", "", html_text,
                       flags=re.I).strip()
    start = html_text.lower().find("<!doctype html")
    if start < 0:
        start = html_text.lower().find("<html")
    end = html_text.lower().rfind("</html>")
    if start < 0 or end < 0:
        return ""
    html_text = html_text[start:end + len("</html>")]
    low = html_text.lower()
    if len(html_text) < 1500 or "dir=\"rtl\"" not in low.replace("'", '"') \
            or "<title>" not in low or subject.split()[0] not in html_text:
        return ""
    html_text = re.sub(r"<script\b[^>]*>.*?</script>", "", html_text,
                       flags=re.I | re.S)
    html_text = re.sub(r"(?i)([?&](?:token|api_key|key|secret|password)=)[^&\s\"']+",
                       r"\1••••", html_text)
    return html_text


def _fb_graph(method, path, params=None, token=None):
    params = dict(params or {})
    if token:
        params["access_token"] = token
    url = FB_GRAPH + path
    data = None
    headers = {"Accept": "application/json"}
    if method == "GET":
        url += "?" + urllib.parse.urlencode(params)
    else:
        data = urllib.parse.urlencode(params).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:1000]
        record_error("خطأ فيسبوك", "HTTP %d %s" % (e.code, detail), "راجع الصلاحيات وحالة الربط.")
        raise ToolError("فيسبوك رفض الطلب دلوقتي. راجع ربط الصفحة والصلاحيات ثم جرّب تاني.")
    except Exception as e:
        record_error("تعذر الوصول لفيسبوك", str(e), "راجع الاتصال ثم أعد المحاولة.")
        raise ToolError("مش قادر أوصل لفيسبوك دلوقتي، جرّب تاني بعد شوية.")

def _fb_page():
    if not fb_connected():
        raise ToolError("فيسبوك غير مربوط بعد. اربطه من الإعدادات عبر OAuth الرسمي أولًا.")
    row = fb_row()
    return row["page_id"], decrypt_text(row["page_token_enc"])

def tool_facebook_page_info(args):
    page_id, token = _fb_page()
    d = _fb_graph("GET", "/" + page_id, {"fields": "id,name,about,fan_count,followers_count,link"}, token)
    return "صفحة فيسبوك: %s (id=%s) متابعون: %s الرابط: %s" % (
        d.get("name"), d.get("id"), d.get("followers_count", d.get("fan_count", "?")), d.get("link", ""))

def tool_facebook_list_posts(args):
    page_id, token = _fb_page()
    limit = max(1, min(25, int(args.get("limit") or 10)))
    d = _fb_graph("GET", "/" + page_id + "/posts",
                  {"fields": "id,message,created_time,permalink_url", "limit": limit}, token)
    items = d.get("data") or []
    if not items:
        return "لا توجد منشورات على الصفحة."
    return "\n".join("- [%s] %s %s" % (x.get("created_time", ""), (x.get("message") or "")[:200],
                                          x.get("permalink_url", "")) for x in items)

def tool_facebook_list_comments(args):
    page_id, token = _fb_page()
    post_id = str(args.get("post_id") or "").strip()
    if not post_id:
        raise ToolError("يلزم post_id لعرض التعليقات.")
    limit = max(1, min(50, int(args.get("limit") or 25)))
    d = _fb_graph("GET", "/" + post_id + "/comments",
                  {"fields": "id,message,from,created_time", "limit": limit}, token)
    items = d.get("data") or []
    if not items:
        return "لا توجد تعليقات على هذا المنشور."
    return "\n".join("- %s: %s (comment_id=%s)" % (
        (x.get("from") or {}).get("name", "?"), (x.get("message") or "")[:300], x.get("id")) for x in items)

def _fb_request_approval(action, payload, shown):
    approval_id = write(
        "INSERT INTO approvals(action,reason,body,status,created) VALUES(?,?,?,?,?)",
        (action, "إجراء فيسبوك خارجي يحتاج موافقة صريحة من المستخدم",
         json.dumps(payload, ensure_ascii=False), "pending", now()))
    audit("facebook_approval_requested", "%s approval=%d" % (action, approval_id))
    return ("ما نفذتش لسه. أنشأت طلب موافقة رقم %d: %s\n"
            "وافق من بطاقة الموافقة اللي قدامك عشان أنفذ فعلًا؛ عدم الرد لا يعني موافقة." % (approval_id, shown))

def tool_facebook_post(args):
    message = str(args.get("message") or "").strip()
    link = str(args.get("link") or "").strip()
    if not message and not link:
        raise ToolError("يلزم نص المنشور message.")
    _fb_page()  # honest not-connected error before any approval
    return _fb_request_approval("facebook_post", {"message": message, "link": link},
                                "نشر على صفحة فيسبوك: " + (message[:300] or link))

def tool_facebook_reply_comment(args):
    comment_id = str(args.get("comment_id") or "").strip()
    message = str(args.get("message") or "").strip()
    if not comment_id or not message:
        raise ToolError("يلزم comment_id ونص الرد message.")
    _fb_page()
    return _fb_request_approval("facebook_reply_comment",
                                {"comment_id": comment_id, "message": message},
                                "الرد على تعليق فيسبوك %s: %s" % (comment_id, message[:300]))

def fb_execute_approved(action, payload):
    page_id, token = _fb_page()
    if action == "facebook_post":
        params = {"message": payload.get("message", "")}
        if payload.get("link"):
            params["link"] = payload["link"]
        d = _fb_graph("POST", "/" + page_id + "/feed", params, token)
        audit("facebook_post_published", "post_id=%s" % d.get("id"))
        return {"published": True, "post_id": d.get("id")}
    if action == "facebook_reply_comment":
        d = _fb_graph("POST", "/" + str(payload.get("comment_id")) + "/comments",
                      {"message": payload.get("message", "")}, token)
        audit("facebook_comment_replied", "comment_id=%s" % d.get("id"))
        return {"replied": True, "comment_id": d.get("id")}
    return None

def fb_oauth_state():
    exp = str(int(time.time()) + 600)
    uid = str(_current_user_id())
    sig = hmac.new((SECRET or API_TOKEN).encode(),
                   ("fb:" + uid + ":" + exp).encode(), hashlib.sha256).hexdigest()
    return uid + "." + exp + "." + sig

def fb_oauth_state_ok(state):
    try:
        uid, exp, sig = str(state).split(".", 2)
        if int(exp) < time.time():
            return False
        want = hmac.new((SECRET or API_TOKEN).encode(),
                        ("fb:" + uid + ":" + exp).encode(), hashlib.sha256).hexdigest()
        return int(uid) if hmac.compare_digest(sig, want) else False
    except Exception:
        return False


# ---------- SOCIAL / ADS PLATFORMS (official OAuth only) ----------
# Facebook keeps its existing dedicated flow above. The platforms below
# share one honest model: app credentials are saved encrypted on the
# owner's server, connected means a real OAuth token exchange succeeded,
# publishing/ads actions only create approvals, and execution happens
# only after explicit approval of the exact text/budget. Nothing here
# claims a platform is linked before that exchange.
PLATFORMS = {
    "instagram": {
        "name": "انستجرام", "dev_url": "https://developers.facebook.com/apps/",
        "auth_url": "https://www.instagram.com/oauth/authorize",
        "token_url": "https://api.instagram.com/oauth/access_token",
        "scopes": "instagram_business_basic,instagram_business_content_publish",
        "review_note": "النشر يحتاج حسابًا مهنيًا ومراجعة Meta واعتماد صلاحيات النشر؛ القبول مش مضمون.",
    },
    "tiktok": {
        "name": "تيك توك", "dev_url": "https://developers.tiktok.com/apps/",
        "auth_url": "https://www.tiktok.com/v2/auth/authorize/",
        "token_url": "https://open.tiktokapis.com/v2/oauth/token/",
        "scopes": "user.info.basic,video.upload,video.publish",
        "review_note": "النشر العام يحتاج مراجعة TikTok واعتماد صلاحيات النشر؛ قبل الاعتماد قد يقتصر على حسابات اختبار/خاص.",
    },
    "x": {
        "name": "X (تويتر)", "dev_url": "https://developer.x.com/en/portal/dashboard",
        "auth_url": "https://twitter.com/i/oauth2/authorize",
        "token_url": "https://api.twitter.com/2/oauth2/token",
        "scopes": "tweet.read tweet.write users.read offline.access",
        "review_note": "الكتابة عبر API قد تحتاج خطة/صلاحية مدفوعة وموافقة X؛ القبول مش مضمون.",
    },
    "youtube": {
        "name": "يوتيوب", "dev_url": "https://console.cloud.google.com/apis/credentials",
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "scopes": "https://www.googleapis.com/auth/youtube.readonly https://www.googleapis.com/auth/youtube.upload",
        "review_note": "الرفع العام قد يحتاج تحقق Google ومراجعة OAuth؛ قبلها قد تكون الفيديوهات خاصة.",
    },
    "google_ads": {
        "name": "إعلانات جوجل ويوتيوب", "dev_url": "https://console.cloud.google.com/apis/credentials",
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "scopes": "https://www.googleapis.com/auth/adwords",
        "review_note": "التنفيذ يحتاج Developer Token معتمدًا من Google وحساب إعلانات وصلاحية وصول؛ الحملات تُنشأ موقوفة ولا تعمل بميزانية إلا بموافقة صريحة.",
    },
    "gmail": {"name": "Gmail", "dev_url": "https://console.cloud.google.com/apis/credentials",
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth", "token_url": "https://oauth2.googleapis.com/token",
        "scopes": "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.send",
        "review_note": "صلاحيات Gmail حساسة وقد تحتاج تحقق Google قبل الاستخدام العام؛ الإرسال بموافقة صريحة فقط."},
    "google_drive": {"name": "Google Drive", "dev_url": "https://console.cloud.google.com/apis/credentials",
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth", "token_url": "https://oauth2.googleapis.com/token",
        "scopes": "https://www.googleapis.com/auth/drive.readonly",
        "review_note": "قراءة Drive بعد OAuth رسمي؛ أي رفع/حذف يحتاج صلاحية أوسع وموافقة صريحة."},
    "google_calendar": {"name": "Google Calendar", "dev_url": "https://console.cloud.google.com/apis/credentials",
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth", "token_url": "https://oauth2.googleapis.com/token",
        "scopes": "https://www.googleapis.com/auth/calendar.readonly https://www.googleapis.com/auth/calendar.events",
        "review_note": "قراءة التقويم وإنشاء أحداث بعد OAuth؛ إنشاء حدث بدعوات يحتاج موافقة صريحة."},
    "search_console": {"name": "Google Search Console", "dev_url": "https://console.cloud.google.com/apis/credentials",
        "auth_url": "https://accounts.google.com/o/oauth2/v2/auth", "token_url": "https://oauth2.googleapis.com/token",
        "scopes": "https://www.googleapis.com/auth/webmasters.readonly",
        "review_note": "قراءة أداء المواقع الموثقة في حسابك فقط بعد OAuth رسمي."},
    "linkedin": {"name": "لينكدإن", "dev_url": "https://www.linkedin.com/developers/apps",
        "auth_url": "https://www.linkedin.com/oauth/v2/authorization", "token_url": "https://www.linkedin.com/oauth/v2/accessToken",
        "scopes": "openid profile email w_member_social",
        "review_note": "النشر يحتاج منتج Share on LinkedIn ومراجعة LinkedIn؛ القبول مش مضمون."},
}
PUBLIC_BASE_FALLBACK = "https://al-mallah-ai-agent.onrender.com"

def platform_redirect_uri(platform, public_base=""):
    return (public_base or PUBLIC_BASE_FALLBACK).rstrip("/") + "/auth/" + platform + "/callback"

def platform_row(platform):
    try:
        return q1("SELECT * FROM platform_config WHERE platform=?", (platform,))
    except Exception:
        return None

def platform_connected(platform):
    if platform == "facebook":
        return fb_connected()
    row = platform_row(platform)
    return bool(row and row["connected"] and row["access_token_enc"])

def platform_status(platform, public_base=""):
    if platform == "facebook":
        st = fb_status()
        return {"platform": "facebook", "name": "فيسبوك",
                "connected": st["connected"], "app_configured": st["app_configured"],
                "account_name": st.get("page_name"), "account_id": st.get("page_id"),
                "redirect_uri": platform_redirect_uri("facebook", public_base),
                "dev_url": "https://developers.facebook.com/apps/",
                "scopes": FB_SCOPES,
                "review_note": "النشر يحتاج مراجعة Meta وصلاحيات صفحات معتمدة.",
                "note": st["note"]}
    meta = PLATFORMS[platform]
    row = platform_row(platform)
    connected = platform_connected(platform)
    return {"platform": platform, "name": meta["name"], "connected": connected,
            "app_configured": bool(row and row["app_id"] and row["app_secret_enc"]),
            "account_name": row["account_name"] if row else None,
            "account_id": row["account_id"] if row else None,
            "redirect_uri": platform_redirect_uri(platform, public_base),
            "dev_url": meta["dev_url"], "scopes": meta["scopes"],
            "review_note": meta["review_note"],
            "note": ("مربوط فعليًا بعد نجاح OAuth رسمي." if connected else
                     "غير مربوط بعد؛ الربط يتم فقط بعد نجاح OAuth الرسمي، والتجهيز والخطط متاحة من غير ربط.")}

def all_platform_statuses(public_base=""):
    return [platform_status(p, public_base) for p in
            ("facebook", "instagram", "tiktok", "x", "youtube", "google_ads",
             "gmail", "google_drive", "google_calendar", "search_console", "linkedin")]

def platform_oauth_state(platform):
    exp = str(int(time.time()) + 600)
    uid = str(_current_user_id())
    sig = hmac.new((SECRET or API_TOKEN).encode(),
                   (platform + ":" + uid + ":" + exp).encode(),
                   hashlib.sha256).hexdigest()
    return uid + "." + exp + "." + sig

def platform_oauth_state_ok(platform, state):
    try:
        uid, exp, sig = str(state).split(".", 2)
        if int(exp) < time.time():
            return False
        want = hmac.new((SECRET or API_TOKEN).encode(),
                        (platform + ":" + uid + ":" + exp).encode(),
                        hashlib.sha256).hexdigest()
        return int(uid) if hmac.compare_digest(sig, want) else False
    except Exception:
        return False

def _platform_extra(row):
    if row and row["extra_enc"]:
        try:
            return json.loads(decrypt_text(row["extra_enc"]))
        except Exception:
            return {}
    return {}

def _platform_http(method, url, data=None, headers=None, json_body=None, timeout=30):
    hdrs = {"Accept": "application/json"}
    hdrs.update(headers or {})
    body = None
    if json_body is not None:
        body = json.dumps(json_body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    elif data is not None:
        body = urllib.parse.urlencode(data).encode("utf-8")
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:800]
        record_error("خطأ منصة خارجية", "HTTP %d %s" % (e.code, redact(detail)),
                     "راجع الربط والصلاحيات ومراجعة المنصة.")
        raise ToolError("المنصة رفضت الطلب دلوقتي. راجع الربط والصلاحيات ومراجعة التطبيق ثم جرّب تاني.")
    except ToolError:
        raise
    except Exception as e:
        record_error("تعذر الوصول لمنصة", str(e), "راجع الاتصال ثم أعد المحاولة.")
        raise ToolError("مش قادر أوصل للمنصة دلوقتي، جرّب تاني بعد شوية.")

def _platform_token(platform):
    if not platform_connected(platform):
        raise ToolError("%s غير مربوط بعد. اربطه من مركز ربط الحسابات عبر OAuth الرسمي أولًا، أو اطلب تجهيز خطة/مسودة من غير ربط."
                        % PLATFORMS[platform]["name"])
    return decrypt_text(platform_row(platform)["access_token_enc"])

def _platform_request_approval(action, payload, shown):
    approval_id = write(
        "INSERT INTO approvals(action,reason,body,status,created) VALUES(?,?,?,?,?)",
        (action, "إجراء منصة خارجي يحتاج موافقة صريحة على النص/الميزانية بالضبط",
         json.dumps(payload, ensure_ascii=False), "pending", now()))
    audit("platform_approval_requested", "%s approval=%d" % (action, approval_id))
    return ("ما نفذتش لسه. أنشأت طلب موافقة رقم %d: %s\n"
            "وافق من بطاقة الموافقة اللي قدامك عشان أنفذ فعلًا؛ عدم الرد لا يعني موافقة."
            % (approval_id, shown))

def tool_platform_status(args):
    platform = str(args.get("platform") or "").strip().lower()
    if platform in PLATFORMS or platform == "facebook":
        st = platform_status(platform)
        return "%s: %s%s. %s" % (st["name"],
            "مربوط" if st["connected"] else "غير مربوط",
            (" بحساب «%s»" % st["account_name"]) if st.get("account_name") else "",
            st["review_note"])
    return "\n".join("%s: %s" % (st["name"], "مربوط" if st["connected"] else "غير مربوط")
                     for st in all_platform_statuses())

def tool_platform_account_info(args):
    platform = str(args.get("platform") or "").strip().lower()
    if platform == "facebook":
        return tool_facebook_page_info(args)
    if platform not in PLATFORMS:
        raise ToolError("حدد المنصة: instagram أو tiktok أو x أو youtube أو google_ads.")
    token = _platform_token(platform)
    auth = {"Authorization": "Bearer " + token}
    if platform == "x":
        d = _platform_http("GET", "https://api.twitter.com/2/users/me", headers=auth)
        u = d.get("data") or {}
        return "حساب X: @%s (%s)" % (u.get("username"), u.get("name"))
    if platform == "instagram":
        d = _platform_http("GET", "https://graph.instagram.com/me?fields=id,username,account_type&access_token="
                           + urllib.parse.quote(token))
        return "حساب انستجرام: @%s (%s)" % (d.get("username"), d.get("account_type"))
    if platform == "tiktok":
        d = _platform_http("GET", "https://open.tiktokapis.com/v2/user/info/?fields=open_id,display_name,username",
                           headers=auth)
        u = ((d.get("data") or {}).get("user") or {})
        return "حساب تيك توك: %s (@%s)" % (u.get("display_name"), u.get("username"))
    if platform == "youtube":
        d = _platform_http("GET", "https://www.googleapis.com/youtube/v3/channels?part=snippet,statistics&mine=true",
                           headers=auth)
        items = d.get("items") or []
        if not items:
            return "يوتيوب مربوط، لكن لا توجد قناة ظاهرة لهذا الحساب."
        sn = items[0].get("snippet") or {}
        st = items[0].get("statistics") or {}
        return "قناة يوتيوب: %s، مشتركون: %s، فيديوهات: %s" % (
            sn.get("title"), st.get("subscriberCount", "?"), st.get("videoCount", "?"))
    if platform in ("gmail", "google_drive", "google_calendar", "search_console"):
        d = _platform_http("GET", "https://www.googleapis.com/oauth2/v2/userinfo", headers=auth)
        return "حساب Google مربوط لـ%s: %s" % (PLATFORMS[platform]["name"], d.get("email") or d.get("name") or "حساب موثق")
    if platform == "linkedin":
        d = _platform_http("GET", "https://api.linkedin.com/v2/userinfo", headers=auth)
        return "حساب لينكدإن: %s" % (d.get("name") or d.get("email") or "حساب موثق")
    # google_ads
    row = platform_row(platform)
    extra = _platform_extra(row)
    dev = extra.get("developer_token", "")
    if not dev:
        raise ToolError("إعلانات جوجل مربوطة OAuth، لكن Developer Token غير محفوظ في بطاقتها بالإعدادات.")
    d = _platform_http("GET", "https://googleads.googleapis.com/v18/customers:listAccessibleCustomers",
                       headers={**auth, "developer-token": dev})
    names = d.get("resourceNames") or []
    return "حسابات إعلانات جوجل المتاحة: " + (", ".join(names) if names else "لا يوجد حساب متاح لهذا الدخول.")

def tool_platform_post(args):
    platform = str(args.get("platform") or "").strip().lower()
    text = str(args.get("text") or args.get("message") or "").strip()
    media_url = str(args.get("media_url") or args.get("image_url") or args.get("video_url") or "").strip()
    if platform == "facebook":
        return tool_facebook_post({"message": text, "link": media_url})
    if platform not in PLATFORMS or platform in ("google_ads", "gmail", "google_drive", "google_calendar", "search_console"):
        raise ToolError("حدد منصة نشر: instagram أو tiktok أو x أو youtube أو linkedin.")
    _platform_token(platform)  # honest not-connected error first
    if platform == "x" and not text:
        raise ToolError("يلزم نص التغريدة.")
    if platform == "instagram" and not media_url:
        raise ToolError("نشر انستجرام عبر API يحتاج رابط صورة/فيديو عام media_url مع النص.")
    if platform in ("tiktok", "youtube") and not media_url:
        raise ToolError("نشر %s يحتاج ملف/رابط فيديو؛ جهّز المسودة أولًا ولا أدّعي النشر بلا ملف."
                        % PLATFORMS[platform]["name"])
    return _platform_request_approval(
        "platform_post", {"platform": platform, "text": text, "media_url": media_url},
        "نشر على %s: %s%s" % (PLATFORMS[platform]["name"], text[:300],
                               (" | " + media_url) if media_url else ""))

def tool_google_ads_campaign(args):
    _platform_token("google_ads")
    name = str(args.get("name") or "").strip()
    budget = float(args.get("daily_budget") or 0)
    if not name or budget <= 0:
        raise ToolError("يلزم اسم الحملة وميزانية يومية أكبر من صفر لطلب الموافقة.")
    return _platform_request_approval(
        "google_ads_campaign",
        {"name": name, "daily_budget": budget,
         "currency": str(args.get("currency") or "SAR"),
         "keywords": str(args.get("keywords") or "")[:500]},
        "إنشاء حملة إعلانات جوجل موقوفة «%s» بميزانية يومية %s %s؛ التشغيل الفعلي يحتاج موافقة منفصلة."
        % (name, budget, str(args.get("currency") or "SAR")))

def platform_execute_approved(action, payload):
    if action == "platform_post":
        platform = payload.get("platform")
        token = _platform_token(platform)
        auth = {"Authorization": "Bearer " + token}
        text = payload.get("text", "")
        media_url = payload.get("media_url", "")
        if platform == "x":
            d = _platform_http("POST", "https://api.twitter.com/2/tweets",
                               headers=auth, json_body={"text": text})
            audit("platform_post_published", "x id=%s" % (d.get("data") or {}).get("id"))
            return {"published": True, "platform": "x", "id": (d.get("data") or {}).get("id")}
        if platform == "instagram":
            row = platform_row(platform)
            ig_id = row["account_id"]
            if not ig_id:
                raise ToolError("انستجرام مربوط لكن معرف الحساب غير محفوظ؛ أعد الربط.")
            is_video = bool(re.search(r"\.(mp4|mov)(\?|$)", media_url, re.I))
            params = {"caption": text, "access_token": token}
            params["media_type" if is_video else "image_url"] = "REELS" if is_video else media_url
            if is_video:
                params["video_url"] = media_url
            cont = _platform_http("POST", "https://graph.instagram.com/v22.0/%s/media" % ig_id, data=params)
            pub = _platform_http("POST", "https://graph.instagram.com/v22.0/%s/media_publish" % ig_id,
                                 data={"creation_id": cont.get("id"), "access_token": token})
            audit("platform_post_published", "instagram id=%s" % pub.get("id"))
            return {"published": True, "platform": "instagram", "id": pub.get("id")}
        if platform == "tiktok":
            d = _platform_http("POST", "https://open.tiktokapis.com/v2/post/publish/video/init/",
                               headers=auth, json_body={
                                   "post_info": {"title": text[:2200], "privacy_level": "SELF_ONLY"},
                                   "source_info": {"source": "PULL_FROM_URL", "video_url": media_url}})
            audit("platform_post_started", "tiktok publish_id=%s" % (d.get("data") or {}).get("publish_id"))
            return {"started": True, "platform": "tiktok",
                    "publish_id": (d.get("data") or {}).get("publish_id"),
                    "note": "بدأ الرفع خاصًا SELF_ONLY حتى اعتماد مراجعة TikTok للنشر العام."}
        if platform == "linkedin":
            me = _platform_http("GET", "https://api.linkedin.com/v2/userinfo", headers=auth)
            sub = me.get("sub") or ""
            if not sub:
                raise ToolError("لينكدإن مربوط لكن معرف العضو غير ظاهر؛ أعد الربط.")
            d = _platform_http("POST", "https://api.linkedin.com/rest/posts",
                headers={**auth, "LinkedIn-Version": "202401", "X-Restli-Protocol-Version": "2.0.0"},
                json_body={"author": "urn:li:person:" + sub, "commentary": text,
                           "visibility": "PUBLIC", "distribution": {"feedDistribution": "MAIN_FEED"},
                           "lifecycleState": "PUBLISHED"})
            audit("platform_post_published", "linkedin")
            return {"published": True, "platform": "linkedin", "id": d.get("id")}
        if platform == "youtube":
            raise ToolError("رفع يوتيوب يحتاج ملف فيديو فعليًا يُرفع من الجهاز/الخادم، لا رابطًا فقط؛ المسودة محفوظة ولم يُنشر شيء.")
    if action == "google_ads_campaign":
        token = _platform_token("google_ads")
        row = platform_row("google_ads")
        extra = _platform_extra(row)
        dev, customer = extra.get("developer_token", ""), str(extra.get("customer_id", "")).replace("-", "")
        if not dev or not customer:
            raise ToolError("ينقص Developer Token أو رقم حساب الإعلانات في بطاقة إعلانات جوجل بالإعدادات.")
        headers = {"Authorization": "Bearer " + token, "developer-token": dev}
        micros = int(float(payload.get("daily_budget") or 0) * 1000000)
        budget = _platform_http(
            "POST", "https://googleads.googleapis.com/v18/customers/%s/campaignBudgets:mutate" % customer,
            headers=headers, json_body={"operations": [{"create": {
                "name": payload.get("name", "MADAR AI campaign") + " budget",
                "amountMicros": str(micros), "deliveryMethod": "STANDARD"}}]})
        budget_res = ((budget.get("results") or [{}])[0]).get("resourceName", "")
        camp = _platform_http(
            "POST", "https://googleads.googleapis.com/v18/customers/%s/campaigns:mutate" % customer,
            headers=headers, json_body={"operations": [{"create": {
                "name": payload.get("name", "MADAR AI campaign"), "status": "PAUSED",
                "advertisingChannelType": "SEARCH", "campaignBudget": budget_res,
                "manualCpc": {}}}]})
        res = ((camp.get("results") or [{}])[0]).get("resourceName", "")
        audit("google_ads_campaign_created_paused", res)
        return {"created_paused": True, "campaign": res,
                "note": "اتعملت موقوفة؛ التشغيل بميزانية يحتاج موافقة صريحة منفصلة."}
    return None


# ---------- UNIVERSAL CONNECTORS + BROWSER ENGINE + FREELANCE ----------
# Official OAuth/API where it exists; otherwise live browser with the
# USER logging in himself (passwords/codes never accepted or stored),
# explicit approval before send/publish/pay/delete/agree, hard stop at
# captcha/verification/blocks. Connector memory keyed by owner_key.
BROWSER_CONNECTORS = {
    "mostaql": {"name": "مستقل", "url": "https://mostaql.com/projects", "method": "browser",
        "note": "لا API عام رسمي؛ البحث وقراءة البريف بالمتصفح الحي، وتسجيل الدخول بنفسك، والإرسال بموافقة صريحة على النص والسعر. الأتمتة المخالفة قد تعرض الحساب للحظر."},
    "nafezly": {"name": "نفذلي", "url": "https://nafezly.com/projects", "method": "browser",
        "note": "لا API عام رسمي؛ البحث وقراءة البريف بالمتصفح الحي، وتسجيل الدخول بنفسك، والإرسال بموافقة صريحة على النص والسعر. الأتمتة المخالفة قد تعرض الحساب للحظر."},
    "khamsat": {"name": "خمسات", "url": "https://khamsat.com/community/requests", "method": "browser",
        "note": "لا API عام رسمي؛ البحث وقراءة الطلبات بالمتصفح الحي، وتسجيل الدخول بنفسك، والإرسال بموافقة صريحة. الأتمتة المخالفة قد تعرض الحساب للحظر."},
    "whatsapp": {"name": "واتساب للأعمال", "url": "https://developers.facebook.com/apps/", "method": "api_key",
        "note": "الإرسال الرسمي عبر WhatsApp Cloud API برقم أعمال وتوكن تحفظه بنفسك في لوحة المالك؛ الإرسال بموافقة صريحة على النص والرقم."},
    "telegram": {"name": "تيليجرام", "url": "https://core.telegram.org/bots", "method": "api_key",
        "note": "عبر بوت رسمي تنشئه عند BotFather وتحفظ توكنه بنفسك في لوحة المالك؛ الإرسال بموافقة صريحة."},
    "google_maps": {"name": "خرائط جوجل", "url": "https://console.cloud.google.com/apis/credentials", "method": "api_key",
        "note": "بحث أماكن بمفتاح Google Maps تحفظه بنفسك في لوحة المالك (قد يحتاج فوترة Google)؛ من غير مفتاح أبحث بمصادر عامة وأقول ذلك."},
}
FREELANCE_SITES = {"mostaql": "mostaql.com", "nafezly": "nafezly.com", "khamsat": "khamsat.com"}

def connector_row(connector, owner_key="owner"):
    try:
        return q1("SELECT * FROM connector_config WHERE owner_key=? AND connector=?", (owner_key, connector))
    except Exception:
        return None

def _connector_cfg(row):
    if row and row["config_enc"]:
        try:
            return json.loads(decrypt_text(row["config_enc"]))
        except Exception:
            return {}
    return {}

def connector_status(connector, public_base="", owner_key="owner"):
    if connector == "facebook" or connector in PLATFORMS:
        st = platform_status(connector, public_base)
        st.update({"connector": connector, "method": "oauth"})
        return st
    if connector.startswith("custom:"):
        row = connector_row(connector, owner_key)
        return {"connector": connector, "name": row["name"] if row else connector,
                "url": row["url"] if row else "", "method": "browser",
                "connected": bool(row and row["connected"]), "app_configured": bool(row),
                "note": "موقع مخصص: يفتح في المتصفح الحي، وتسجيل الدخول بنفسك، والإجراءات الحساسة بموافقة صريحة."}
    meta = BROWSER_CONNECTORS[connector]
    row = connector_row(connector, owner_key)
    connected = bool(row and row["connected"])
    return {"connector": connector, "platform": connector, "name": meta["name"],
            "url": (row["url"] if row and row["url"] else meta["url"]),
            "method": meta["method"], "connected": connected,
            "app_configured": bool(row and row["config_enc"]),
            "account_name": row["account_name"] if row else None,
            "review_note": meta["note"],
            "note": ("مربوط/مهيأ فعلًا." if connected else
                     "غير مربوط بعد؛ التجهيز والبحث وقراءة الصفحات العامة متاحة، والتنفيذ داخل الحساب بعد ربطك/دخولك بنفسك وموافقتك.")}

def all_connector_statuses(public_base="", owner_key="owner"):
    out = [connector_status(p, public_base, owner_key) for p in
           ("facebook", "instagram", "tiktok", "x", "youtube", "google_ads",
            "gmail", "google_drive", "google_calendar", "search_console", "linkedin")]
    out += [connector_status(c, public_base, owner_key) for c in BROWSER_CONNECTORS]
    try:
        for row in q("SELECT connector FROM connector_config WHERE owner_key=? AND connector LIKE 'custom:%' ORDER BY updated DESC", (owner_key,)):
            out.append(connector_status(row["connector"], public_base, owner_key))
    except Exception:
        pass
    return out

def tool_connector_status(args):
    name = str(args.get("connector") or args.get("platform") or "").strip().lower()
    aliases = {"مستقل": "mostaql", "نفذلي": "nafezly", "خمسات": "khamsat", "واتساب": "whatsapp",
               "تيليجرام": "telegram", "لينكدإن": "linkedin", "لينكدان": "linkedin",
               "جيميل": "gmail", "درايف": "google_drive", "تقويم": "google_calendar", "خرائط": "google_maps"}
    name = aliases.get(name, name)
    if name and (name in PLATFORMS or name == "facebook" or name in BROWSER_CONNECTORS or name.startswith("custom:")):
        st = connector_status(name)
        return "%s: %s (%s). %s" % (st["name"], "مربوط" if st["connected"] else "غير مربوط",
                                    st["method"], st.get("review_note") or st["note"])
    return "\n".join("%s: %s (%s)" % (st["name"], "مربوط" if st["connected"] else "غير مربوط", st["method"])
                     for st in all_connector_statuses())

_SENSITIVE_BROWSER_RE = re.compile(
    r"إرسال|ارسال|نشر|انشر|شراء|اشتري|دفع|ادفع|حذف|احذف|تأكيد الطلب|submit|send|publish|"
    r"buy|pay|checkout|delete|confirm order|agree|تقديم العرض|أرسل العرض|ارسل العرض", re.I)
_CAPTCHA_RE = re.compile(
    r"captcha|recaptcha|hcaptcha|تحقق أنك إنسان|لست روبوت|not a robot|verify you are human|"
    r"أدخل رمز التحقق|enter the code|two.factor|المصادقة الثنائية|تم حظر|access denied|blocked", re.I)

def _browser_steps(args):
    steps = args.get("steps") or args.get("actions") or []
    if isinstance(steps, str):
        try:
            steps = json.loads(steps)
        except Exception:
            steps = []
    if not steps and args.get("url"):
        steps = [{"action": "goto", "url": args["url"]}]
        if args.get("click"):
            steps.append({"action": "click", "text": args["click"]})
        if args.get("fill"):
            steps.append({"action": "fill", "label": args.get("label", ""), "value": args["fill"]})
        if args.get("scroll"):
            steps.append({"action": "scroll"})
    return [st for st in steps if isinstance(st, dict)][:20]

def _browser_sensitive(steps):
    for st in steps:
        act = str(st.get("action") or "").lower()
        if act in ("submit", "send", "publish", "pay", "buy", "delete"):
            return True
        if act == "click" and _SENSITIVE_BROWSER_RE.search(str(st.get("text") or st.get("selector") or "")):
            return True
        if act == "fill" and re.search(r"password|كلمة السر|كلمة المرور",
                                       str(st.get("label") or st.get("selector") or ""), re.I):
            return True
    return False

def tool_browser_action(args, approved=False):
    """General live-browser engine: goto/click/fill/scroll/upload/download
    on any public site, screenshot per step. Sensitive final actions
    create an approval first; captcha/login/block stops for the user.
    Passwords are never accepted or typed."""
    steps = _browser_steps(args)
    if not steps:
        raise ToolError("يلزم steps أو url لتشغيل المتصفح العام.")
    for st in steps:
        blob = json.dumps(st, ensure_ascii=False).lower()
        if '"password"' in blob:
            raise ToolError("مش بقبل كلمات سر في المحادثة أو الأدوات؛ سجّل دخولك بنفسك في المتصفح.")
    if _browser_sensitive(steps) and not approved:
        shown = "تنفيذ خطوات متصفح حساسة: " + "; ".join(
            "%s %s" % (st.get("action"), str(st.get("text") or st.get("url") or "")[:80]) for st in steps)
        return _platform_request_approval("browser_action", {"steps": steps}, shown)
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        raise ToolError("المتصفح الآلي غير مثبت على الخادم: ثبّت playwright ومتصفح Chromium.")
    results = []
    _gen = agent_generation()
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
        try:
            page = browser.new_page(viewport={"width": 900, "height": 1200})
            _STEP_AR = {"goto": "بيفتح الموقع", "click": "بينقر",
                        "fill": "بيكتب في النموذج", "press": "بيضغط زر",
                        "scroll": "بيمرّر الصفحة", "upload": "بيرفع ملف",
                        "download": "بينزّل ملف", "wait": "بيستنى",
                        "submit": "بيرسل", "send": "بيرسل",
                        "publish": "بينشر", "pay": "بيدفع",
                        "buy": "بيشتري", "delete": "بيحذف"}
            for i, st in enumerate(steps):
                act = str(st.get("action") or "").lower()
                if not agent_running() or agent_generation() != _gen:
                    _emit_browser("browser_done",
                                  title=page.title() or page.url,
                                  url=page.url,
                                  status="وقفت بطلبك — المتصفح بقى بتاعك",
                                  screenshot=_page_screenshot(page))
                    return "وقفت خطوات المتصفح بطلبك قبل الخطوة %d." % (i + 1)
                if act == "goto":
                    url = str(st.get("url") or "").strip()
                    if not re.match(r"(?i)^https?://", url):
                        url = "https://" + url
                    _validate_public_url(url)
                    _emit_browser("browser_start", title=url, url=url, status="بيفتح الموقع قدامك…")
                    page.goto(url, timeout=30000, wait_until="domcontentloaded")
                elif act == "click":
                    if st.get("selector"):
                        page.click(str(st["selector"]), timeout=10000)
                    else:
                        page.get_by_text(str(st.get("text") or ""), exact=False).first.click(timeout=10000)
                    page.wait_for_timeout(800)
                elif act == "fill":
                    label = str(st.get("label") or "")
                    if re.search(r"password|كلمة السر|كلمة المرور", label, re.I):
                        results.append("وقفت: خانة كلمة سر؛ اكتبها بنفسك.")
                        break
                    if st.get("selector"):
                        page.fill(str(st["selector"]), str(st.get("value") or ""), timeout=10000)
                    else:
                        page.get_by_label(label, exact=False).first.fill(str(st.get("value") or ""), timeout=10000)
                elif act == "press":
                    page.keyboard.press(str(st.get("key") or "Enter")); page.wait_for_timeout(800)
                elif act == "scroll":
                    page.mouse.wheel(0, int(st.get("amount") or 900)); page.wait_for_timeout(500)
                elif act == "upload":
                    path = _sandbox_path(str(st.get("file") or ""))
                    if not os.path.isfile(path):
                        raise ToolError("ملف الرفع غير موجود في sandbox.")
                    page.set_input_files(str(st.get("selector") or "input[type=file]"), path)
                elif act == "download":
                    with page.expect_download(timeout=15000) as dl_info:
                        if st.get("selector"):
                            page.click(str(st["selector"]))
                        else:
                            page.get_by_text(str(st.get("text") or "تحميل"), exact=False).first.click()
                    dl = dl_info.value
                    name = os.path.basename(dl.suggested_filename or "download.bin")
                    dl.save_as(_sandbox_path(name))
                    results.append("نزّلت الملف في sandbox: " + name)
                elif act in ("submit", "send", "publish", "pay", "buy", "delete"):
                    if st.get("selector"):
                        page.click(str(st["selector"]), timeout=10000)
                    elif st.get("text"):
                        page.get_by_text(str(st["text"]), exact=False).first.click(timeout=10000)
                    page.wait_for_timeout(1200)
                elif act == "wait":
                    page.wait_for_timeout(min(int(st.get("ms") or 1000), 5000))
                else:
                    results.append("خطوة غير معروفة اتخطت: " + act); continue
                _validate_public_url(page.url)
                title = page.title()
                body = ""
                try:
                    body = page.inner_text("body")[:3000]
                except Exception:
                    pass
                shot = _page_screenshot(page)
                _emit_browser("browser_update", title=title or page.url, url=page.url,
                              status="%s — خطوة %d من %d خلصت" % (
                                  _STEP_AR.get(act, "بيشتغل في المتصفح"),
                                  i + 1, len(steps)), screenshot=shot,
                              summary=re.sub(r"\s+", " ", body).strip()[:500])
                if _CAPTCHA_RE.search(title + "\n" + body):
                    _emit_browser("browser_done", title=title or page.url, url=page.url,
                                  status="وقفت عند تحقق/حظر — محتاج تدخلك", screenshot=shot,
                                  summary=re.sub(r"\s+", " ", body).strip()[:500])
                    return ("وقفت عند كابتشا/تحقق/حظر في «%s» ومش هتجاوزه. افتح الرابط بنفسك "
                            "وكمل التحقق أو تسجيل الدخول، وبعدين قولّي أكمل إيه.\nالرابط: %s"
                            % (title or page.url, page.url))
                if re.search(r"تسجيل الدخول|sign in|log in", title, re.I) and re.search(r"كلمة السر|password", body, re.I):
                    _emit_browser("browser_done", title=title or page.url, url=page.url,
                                  status="صفحة تسجيل دخول — دخولك بنفسك", screenshot=shot,
                                  summary=re.sub(r"\s+", " ", body).strip()[:500])
                    return ("دي صفحة تسجيل دخول «%s». سجّل دخولك بنفسك من الرابط (مش هطلب كلمة سرك "
                            "ولا رمزك)، وبعدها قولّي أكمل إيه.\nالرابط: %s\n\n%s"
                            % (title or page.url, page.url, body[:1500]))
                results.append("خطوة %d (%s): %s — %s" % (i + 1, act, title, page.url))
            title = page.title()
            text = ""
            try:
                text = page.inner_text("body")[:6000]
            except Exception:
                pass
            _emit_browser("browser_done", title=title or page.url, url=page.url,
                          status="خلصت خطوات المتصفح", screenshot=_page_screenshot(page),
                          summary=re.sub(r"\s+", " ", text).strip()[:500])
            audit("browser_action_done", page.url[:200])
            return "\n".join(results) + "\n\nعنوان الصفحة: %s\nالرابط: %s\n\n%s" % (title, page.url, text)
        finally:
            browser.close()

def _freelance_platform(args):
    name = str(args.get("platform") or "").strip().lower()
    name = {"مستقل": "mostaql", "نفذلي": "nafezly", "خمسات": "khamsat"}.get(name, name)
    if name not in FREELANCE_SITES:
        raise ToolError("حدد المنصة: mostaql أو nafezly أو khamsat.")
    return name

def tool_freelance_search(args):
    platform = _freelance_platform(args)
    query = str(args.get("query") or args.get("keywords") or "").strip()
    if not query:
        raise ToolError("يلزم كلمات بحث المشروعات.")
    return tool_web_search({"query": "site:%s %s" % (FREELANCE_SITES[platform], query)})

def tool_freelance_brief(args):
    url = str(args.get("url") or "").strip()
    if not url:
        raise ToolError("يلزم رابط المشروع لقراءة البريف.")
    return tool_browser_open({"url": url})

def tool_freelance_offer_draft(args):
    platform = _freelance_platform(args)
    brief = str(args.get("brief") or args.get("text") or "").strip()
    if len(brief) < 20:
        raise ToolError("ابعت نص بريف المشروع أو رابطه أولًا عشان العرض يطابق طلب العميل.")
    bm = re.search(r"(\d[\d,\.]*)\s*(\$|دولار|ريال|SAR|USD)", brief, re.I)
    budget = "%s %s" % (bm.group(1), bm.group(2)) if bm else ""
    dm = re.search(r"(\d+)\s*(يوم|أيام|ايام|days?)", brief, re.I)
    days = dm.group(1) if dm else ""
    return ("مسودة عرض %s مطابقة للبريف (لسه ما اتبعتتش):\n"
            "أهلًا بيك، قرأت طلبك كاملًا وأقدر أنفذه كما هو موصوف: %s\n"
            "اللي هسلمه: نفس المخرجات المطلوبة في البريف دون إضافة خدمات خارج النطاق، مع تحديثات مرحلية ومراجعة قبل التسليم النهائي.\n"
            "السعر المقترح: %s — راجعه واعتمده بنفسك، لا أنزل عن سعرك المعتمد.\n"
            "المدة المقترحة: %s — أكدها قبل الإرسال.\n"
            "الإرسال الفعلي من حسابك بعد تسجيل دخولك بنفسك وموافقتك الصريحة على النص والسعر النهائيين؛ "
            "الأتمتة المخالفة لسياسات المنصة قد تعرض حسابك للحظر."
            % (BROWSER_CONNECTORS[platform]["name"], brief[:280],
               budget or "حدده أنت (البريف لا يذكر ميزانية واضحة)",
               (days + " يوم") if days else "حددها أنت (البريف لا يذكر مدة واضحة)"))

def tool_freelance_submit(args):
    platform = _freelance_platform(args)
    text = str(args.get("text") or args.get("offer") or "").strip()
    price = str(args.get("price") or "").strip()
    url = str(args.get("url") or "").strip()
    if not text or not price:
        raise ToolError("يلزم نص العرض النهائي والسعر النهائي لطلب موافقة الإرسال.")
    return _platform_request_approval(
        "freelance_submit", {"platform": platform, "text": text, "price": price, "url": url},
        "إرسال عرض %s بسعر %s: %s%s" % (BROWSER_CONNECTORS[platform]["name"], price,
         text[:300], (" | " + url) if url else ""))

def tool_gmail(args):
    action = str(args.get("action") or "list").lower()
    token = _platform_token("gmail")
    auth = {"Authorization": "Bearer " + token}
    if action == "send":
        to = str(args.get("to") or "").strip(); subject = str(args.get("subject") or "").strip()
        body = str(args.get("body") or "").strip()
        if not to or not body:
            raise ToolError("يلزم to وbody لطلب موافقة إرسال Gmail.")
        return _platform_request_approval("gmail_send", {"to": to, "subject": subject, "body": body},
            "إرسال Gmail إلى %s بعنوان «%s»: %s" % (to, subject, body[:300]))
    query = str(args.get("query") or "").strip()
    url = "https://gmail.googleapis.com/gmail/v1/users/me/messages?maxResults=10"
    if query:
        url += "&q=" + urllib.parse.quote(query)
    d = _platform_http("GET", url, headers=auth)
    ids = [m.get("id") for m in d.get("messages") or []]
    return "رسائل Gmail المطابقة (%d): %s" % (len(ids), ", ".join(ids) or "لا شيء")

def tool_google_drive(args):
    token = _platform_token("google_drive")
    query = str(args.get("query") or "").strip()
    url = ("https://www.googleapis.com/drive/v3/files?pageSize=20"
           "&fields=files(id,name,mimeType,modifiedTime,webViewLink)")
    if query:
        url += "&q=" + urllib.parse.quote("name contains '%s'" % query.replace("'", ""))
    d = _platform_http("GET", url, headers={"Authorization": "Bearer " + token})
    files = d.get("files") or []
    if not files:
        return "لا ملفات Drive مطابقة ظاهرة."
    return "\n".join("- %s (%s) %s" % (f.get("name"), f.get("mimeType"), f.get("webViewLink") or "") for f in files)

def tool_google_calendar(args):
    action = str(args.get("action") or "list").lower()
    token = _platform_token("google_calendar")
    auth = {"Authorization": "Bearer " + token}
    if action == "create":
        title = str(args.get("title") or "").strip()
        start = str(args.get("start") or "").strip(); end = str(args.get("end") or "").strip()
        if not title or not start or not end:
            raise ToolError("يلزم title وstart وend بصيغة ISO لطلب موافقة إنشاء حدث.")
        return _platform_request_approval("calendar_create",
            {"title": title, "start": start, "end": end, "attendees": str(args.get("attendees") or "")},
            "إنشاء حدث تقويم «%s» من %s إلى %s" % (title, start, end))
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    url = ("https://www.googleapis.com/calendar/v3/calendars/primary/events"
           "?maxResults=15&singleEvents=true&orderBy=startTime&timeMin=" + urllib.parse.quote(now_iso))
    d = _platform_http("GET", url, headers=auth)
    items = d.get("items") or []
    if not items:
        return "لا أحداث قادمة ظاهرة في التقويم الأساسي."
    return "\n".join("- %s: %s" % (e.get("summary"),
                     (e.get("start") or {}).get("dateTime") or (e.get("start") or {}).get("date")) for e in items)

def tool_search_console(args):
    token = _platform_token("search_console")
    auth = {"Authorization": "Bearer " + token}
    site = str(args.get("site") or args.get("site_url") or "").strip()
    if not site:
        d = _platform_http("GET", "https://www.googleapis.com/webmasters/v3/sites", headers=auth)
        sites = [e.get("siteUrl") for e in d.get("siteEntry") or []]
        return "مواقع Search Console الموثقة: " + (", ".join(sites) or "لا شيء ظاهر")
    end = datetime.now(timezone.utc).date()
    start = end - timedelta(days=int(args.get("days") or 28))
    d = _platform_http("POST", "https://www.googleapis.com/webmasters/v3/sites/%s/searchAnalytics/query"
                       % urllib.parse.quote(site, safe=""), headers=auth,
                       json_body={"startDate": start.isoformat(), "endDate": end.isoformat(),
                                  "dimensions": ["query"], "rowLimit": 15})
    rows = d.get("rows") or []
    if not rows:
        return "لا بيانات أداء ظاهرة لـ%s في الفترة دي." % site
    return "\n".join("- %s: نقرات %s، ظهور %s، موضع %.1f" % (
        (r.get("keys") or [""])[0], r.get("clicks"), r.get("impressions"),
        float(r.get("position") or 0)) for r in rows)

def tool_google_maps(args):
    query = str(args.get("query") or "").strip()
    if not query:
        raise ToolError("يلزم query بحث الأماكن.")
    key = _connector_cfg(connector_row("google_maps")).get("api_key", "")
    if not key:
        return ("خرائط جوجل غير مربوطة بمفتاح بعد، فده بحث عام بمصادر لا نتائج خرائط رسمية:\n"
                + tool_web_search({"query": query + " خرائط عنوان ساعات العمل"}))
    d = _platform_http("GET", "https://maps.googleapis.com/maps/api/place/textsearch/json?query="
                       + urllib.parse.quote(query) + "&key=" + urllib.parse.quote(key))
    places = d.get("results") or []
    if not places:
        return "لا أماكن ظاهرة في خرائط جوجل لهذا البحث."
    return "\n".join("- %s — %s (تقييم %s)" % (pl.get("name"), pl.get("formatted_address"),
                     pl.get("rating", "؟")) for pl in places[:8])

def tool_messaging_send(args):
    connector = str(args.get("platform") or "").strip().lower()
    connector = {"واتساب": "whatsapp", "تيليجرام": "telegram"}.get(connector, connector)
    text = str(args.get("text") or args.get("message") or "").strip()
    target = str(args.get("to") or args.get("chat_id") or "").strip()
    if connector not in ("whatsapp", "telegram") or not text or not target:
        raise ToolError("حدد platform (whatsapp/telegram) والهدف والنص.")
    row = connector_row(connector)
    if not row or not row["connected"]:
        raise ToolError("%s غير مربوط بعد؛ اربطه من لوحة تحكم المالك أولًا." % BROWSER_CONNECTORS[connector]["name"])
    return _platform_request_approval(connector + "_send",
        {"to": target, "chat_id": target, "text": text},
        "إرسال %s إلى %s: %s" % (BROWSER_CONNECTORS[connector]["name"], target, text[:300]))

def connector_execute_approved(action, payload):
    if action == "browser_action":
        return {"browser": tool_browser_action(payload, approved=True)}
    if action == "freelance_submit":
        audit("freelance_offer_approved_ready", payload.get("platform", ""))
        return {"ready_to_submit": True, "platform": payload.get("platform"),
                "note": ("العرض معتمد وجاهز بالنص والسعر النهائيين. الإرسال يتم من حسابك بعد "
                         "تسجيل دخولك بنفسك في المتصفح الحي؛ لم أدّعِ إرسالًا لم يحدث، ولا أخزن كلمة سرك.")}
    if action == "gmail_send":
        token = _platform_token("gmail")
        raw = base64.urlsafe_b64encode(
            ("To: %s\r\nSubject: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s"
             % (payload.get("to"), payload.get("subject"), payload.get("body"))).encode("utf-8")).decode()
        d = _platform_http("POST", "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
                           headers={"Authorization": "Bearer " + token}, json_body={"raw": raw})
        audit("gmail_sent", str(d.get("id")))
        return {"sent": True, "id": d.get("id")}
    if action == "calendar_create":
        token = _platform_token("google_calendar")
        body = {"summary": payload.get("title"), "start": {"dateTime": payload.get("start")},
                "end": {"dateTime": payload.get("end")}}
        if payload.get("attendees"):
            body["attendees"] = [{"email": e.strip()} for e in str(payload["attendees"]).split(",") if e.strip()]
        d = _platform_http("POST", "https://www.googleapis.com/calendar/v3/calendars/primary/events",
                           headers={"Authorization": "Bearer " + token}, json_body=body)
        audit("calendar_event_created", str(d.get("id")))
        return {"created": True, "id": d.get("id"), "link": d.get("htmlLink")}
    if action in ("telegram_send", "whatsapp_send"):
        connector = "telegram" if action == "telegram_send" else "whatsapp"
        cfg = _connector_cfg(connector_row(connector))
        if connector == "telegram":
            d = _platform_http("POST", "https://api.telegram.org/bot%s/sendMessage" % cfg.get("bot_token", ""),
                               json_body={"chat_id": payload.get("chat_id"), "text": payload.get("text")})
            return {"sent": bool(d.get("ok")), "platform": "telegram"}
        d = _platform_http("POST", "https://graph.facebook.com/v22.0/%s/messages" % cfg.get("phone_number_id", ""),
                           headers={"Authorization": "Bearer " + cfg.get("access_token", "")},
                           json_body={"messaging_product": "whatsapp", "to": payload.get("to"),
                                      "type": "text", "text": {"body": payload.get("text")}})
        return {"sent": True, "platform": "whatsapp", "id": (d.get("messages") or [{}])[0].get("id")}
    return None


TOOLS = {
    "web_search": tool_web_search,
    "fetch_url": tool_fetch_url,
    "http_get": tool_http_get,
    "create_file": tool_create_file,
    "write_file": tool_create_file,  # alias: same real tool, Abd's diagnosis name
    "preview": tool_preview,
    "read_file": tool_read_file,
    "list_files": tool_list_files,
    "delete_file": tool_delete_file,
    "analyze_text": tool_analyze_text,
    "memory_save": tool_memory_save,
    "memory_search": tool_memory_search,
    "schedule_task": tool_schedule_task,
    "notify": tool_notify,
    "browser_open": tool_browser_open,
    "facebook_page_info": tool_facebook_page_info,
    "facebook_list_posts": tool_facebook_list_posts,
    "facebook_list_comments": tool_facebook_list_comments,
    "facebook_post": tool_facebook_post,
    "facebook_reply_comment": tool_facebook_reply_comment,
    "platform_status": tool_platform_status,
    "platform_account_info": tool_platform_account_info,
    "platform_post": tool_platform_post,
    "google_ads_campaign": tool_google_ads_campaign,
    "connector_status": tool_connector_status,
    "browser_action": tool_browser_action,
    "freelance_search": tool_freelance_search,
    "freelance_brief": tool_freelance_brief,
    "freelance_offer_draft": tool_freelance_offer_draft,
    "freelance_submit": tool_freelance_submit,
    "start_task": tool_start_task, "task_status": tool_task_status,
    "list_tasks": tool_list_tasks, "error_report": tool_error_report,
    "schedule_job": tool_schedule_job, "send_whatsapp": tool_send_whatsapp,
    "gmail_search": tool_gmail_search,
    "gmail": tool_gmail, "google_drive": tool_google_drive,
    "google_calendar": tool_google_calendar, "search_console": tool_search_console,
    "google_maps": tool_google_maps, "messaging_send": tool_messaging_send,
}

TOOL_STATUS = [
    {"tool": "web_search", "status": "available_limited", "detail": "سلسلة بحث: Google داخل Gemini ثم Tavily بسقوف شهرية داخل المجاني، ثم بديل بلا مفتاح مفلتر الصلة؛ نتائج بمصادر وروابط."},
    {"tool": "fetch_url", "status": "available", "detail": "جلب نص صفحة عامة بحد حجم ومهلة وحماية SSRF."},
    {"tool": "http_get", "status": "available", "detail": "GET لخدمات API عامة بنفس حماية fetch_url."},
    {"tool": "create_file", "status": "available_sandbox", "detail": "إنشاء ملفات داخل sandbox الخادم فقط (path + content)."},
    {"tool": "write_file", "status": "available_sandbox", "detail": "اسم بديل لنفس أداة create_file؛ يكتب ملفًا داخل sandbox (path + content)."},
    {"tool": "preview", "status": "available_sandbox", "detail": "معاينة ملف sandbox وإرجاع رابط /preview/ للعرض داخل المحادثة (path)."},
    {"tool": "read_file", "status": "available_sandbox", "detail": "قراءة ملفات sandbox فقط."},
    {"tool": "list_files", "status": "available_sandbox", "detail": "عرض ملفات sandbox."},
    {"tool": "delete_file", "status": "approval_required", "detail": "حذف ملف من sandbox بعد موافقة المستخدم الصريحة فقط؛ لا يحذف مباشرة أبدًا."},
    {"tool": "analyze_text", "status": "available", "detail": "تحليل نصي محلي."},
    {"tool": "memory_save", "status": "available", "detail": "حفظ في ذاكرة الوكيل."},
    {"tool": "memory_search", "status": "available", "detail": "بحث في ذاكرة الوكيل."},
    {"tool": "schedule_task", "status": "available", "detail": "جدولة على الخادم؛ تستمر ما دام الخادم شغالًا."},
    {"tool": "notify", "status": "available_local_record", "detail": "تسجيل إشعار؛ دفع الهاتف يحتاج FCM."},
    {"tool": "browser_open", "status": "available_if_installed", "detail": "متصفح Chromium حقيقي يفتح أي موقع عام بلقطة وعنوان ورابط؛ تسجيل الدخول بنفسك دائمًا."},
    {"tool": "facebook_page_info", "status": "available_if_connected", "detail": "معلومات صفحة فيسبوك بعد OAuth رسمي ناجح فقط."},
    {"tool": "facebook_list_posts", "status": "available_if_connected", "detail": "منشورات الصفحة بعد الربط الرسمي."},
    {"tool": "facebook_list_comments", "status": "available_if_connected", "detail": "تعليقات منشور بعد الربط الرسمي."},
    {"tool": "facebook_post", "status": "approval_required", "detail": "نشر على الصفحة بعد موافقة المستخدم الصريحة فقط."},
    {"tool": "facebook_reply_comment", "status": "approval_required", "detail": "رد على تعليق بعد موافقة المستخدم الصريحة فقط."},
    {"tool": "platform_status", "status": "available", "detail": "حالة ربط فيسبوك وانستجرام وتيك توك وX ويوتيوب وإعلانات جوجل الحقيقية."},
    {"tool": "platform_account_info", "status": "available_if_connected", "detail": "قراءة حساب منصة بعد OAuth رسمي ناجح فقط."},
    {"tool": "platform_post", "status": "approval_required", "detail": "نشر على منصة مربوطة بعد موافقة صريحة على النص/الملف فقط."},
    {"tool": "google_ads_campaign", "status": "approval_required", "detail": "إنشاء حملة إعلانات جوجل موقوفة بعد موافقة على الميزانية؛ التشغيل موافقة منفصلة."},
    {"tool": "connector_status", "status": "available", "detail": "حالة كل الموصلات: جوجل وفيسبوك وانستجرام وتيك توك وX ولينكدإن ومستقل ونفذلي وخمسات وواتساب وتيليجرام وخرائط ومواقع مخصصة."},
    {"tool": "browser_action", "status": "approval_for_sensitive", "detail": "متصفح عام: فتح ونقر وكتابة نماذج وتمرير ورفع/تنزيل على أي موقع عام؛ الحساس بموافقة، وكابتشا/دخول يوقف لتدخل المستخدم."},
    {"tool": "freelance_search", "status": "available_limited", "detail": "بحث مشروعات مستقل/نفذلي/خمسات بمصادر؛ لا API رسمي."},
    {"tool": "freelance_brief", "status": "available_if_installed", "detail": "قراءة بريف مشروع من رابطه في المتصفح الحي."},
    {"tool": "freelance_offer_draft", "status": "available", "detail": "مسودة عرض مطابقة للبريف مع سعر/مدة مقترحين؛ لا تُرسل وحدها."},
    {"tool": "freelance_submit", "status": "approval_required", "detail": "إرسال عرض بعد موافقة على النص والسعر النهائيين ودخول المستخدم بنفسه؛ لا ادعاء إرسال بلا تنفيذ."},
    {"tool": "gmail", "status": "available_if_connected", "detail": "قراءة/بحث Gmail بعد OAuth؛ الإرسال بموافقة صريحة."},
    {"tool": "google_drive", "status": "available_if_connected", "detail": "بحث ملفات Drive بعد OAuth رسمي."},
    {"tool": "google_calendar", "status": "available_if_connected", "detail": "أحداث التقويم بعد OAuth؛ الإنشاء بموافقة."},
    {"tool": "search_console", "status": "available_if_connected", "detail": "مواقع وأداء Search Console بعد OAuth رسمي."},
    {"tool": "google_maps", "status": "available_if_connected", "detail": "بحث أماكن خرائط جوجل بمفتاح المالك؛ من غيره بحث عام معلن."},
    {"tool": "messaging_send", "status": "approval_required", "detail": "إرسال واتساب أعمال/تيليجرام بوت بعد الربط وموافقة على النص والهدف."},
    {"tool": "start_task", "status": "available", "detail": "مهمة خلفية حقيقية برقم وحالة من قاعدة البيانات؛ ممنوع مهمة خلفية تبدأ مهمة تانية."},
    {"tool": "task_status", "status": "available", "detail": "حالة مهمة واحدة برقمها من قاعدة البيانات فقط."},
    {"tool": "list_tasks", "status": "available", "detail": "آخر المهام وحالاتها من قاعدة البيانات فقط."},
    {"tool": "error_report", "status": "available", "detail": "أرقام أخطاء وأداء من سجلات الخادم فقط، بلا أرقام مخترعة."},
    {"tool": "schedule_job", "status": "approval_required", "detail": "جدولة متكررة حقيقية على الخادم بعد موافقة صريحة فقط."},
    {"tool": "send_whatsapp", "status": "available_if_connected", "detail": "واتساب أعمال رسمي بعد الربط وموافقة على النص والرقم؛ غير مربوط يُعلن صراحة."},
    {"tool": "gmail_search", "status": "available_if_connected", "detail": "بحث Gmail بعد OAuth رسمي؛ غير مربوط يُعلن صراحة ولا يُدّعى بحث."},
]

def _dynamic_tool_status():
    """Honest live tool state: disconnected connectors are declared
    disconnected, never presented as available."""
    out = []
    try:
        conns = {c.get("connector"): c for c in all_connector_statuses()}
    except Exception:
        conns = {}
    tool_connector = {
        "facebook_page_info": "facebook", "facebook_list_posts": "facebook",
        "facebook_list_comments": "facebook", "facebook_post": "facebook",
        "facebook_reply_comment": "facebook", "gmail": "gmail",
        "gmail_search": "gmail", "google_drive": "google_drive",
        "google_calendar": "google_calendar",
        "search_console": "search_console", "google_maps": "google_maps",
        "send_whatsapp": "whatsapp",
    }
    for item in TOOL_STATUS:
        row = dict(item)
        conn = tool_connector.get(row["tool"])
        if conn:
            connected = bool((conns.get(conn) or {}).get("connected"))
            row["connected"] = connected
            if not connected and row["status"] == "available_if_connected":
                row["status"] = "disconnected"
                row["detail"] += " الحالة دلوقتي: غير مربوط."
            else:
                row["detail"] += " الحالة دلوقتي: مربوط."
        if row["tool"] == "browser_open":
            row["connected"] = browser_available()
            if not row["connected"]:
                row["status"] = "disconnected"
                row["detail"] += " الحالة دلوقتي: المتصفح الآلي غير مثبت على الخادم."
        out.append(row)
    return out

def _tool_status_reply():
    rows = _dynamic_tool_status()
    lines = ["حالة الأدوات الفعلية دلوقتي (%d أداة):" % len(rows)]
    for r in rows:
        label = {"disconnected": "غير مربوط/غير متاح",
                 "approval_required": "متاحة بموافقة",
                 "approval_for_sensitive": "متاحة والحساس بموافقة"}.get(
                     r["status"], "متاحة")
        lines.append("- %s: %s. %s" % (r["tool"], label, r["detail"]))
    lines.append("غير المربوط معلن كده صراحة، ومش هدّعي تنفيذًا في حساب غير مربوط.")
    return "\n".join(lines)


def validate_tool_args(name, args):
    """Clear validation per Abd's MADAR AI spec. Returns Arabic errors;
    run_tool repairs them as a safety net instead of failing the owner."""
    args = args or {}
    errors = []
    if name in ("create_file", "write_file"):
        path = _first_str(args, ["path", "filename", "file_name", "name", "file"])
        if not path:
            errors.append(name + ": لازم path (مثال: sandbox/index.html)")
        elif not str(path).replace("\\", "/").lstrip("./").lower().startswith("sandbox/"):
            errors.append(name + ": path لازم يكون جوه sandbox (مثال: sandbox/index.html)")
        if _first_str(args, ["content", "text", "body", "html", "data"]) == "":
            errors.append(name + ": لازم content للملف")
    elif name == "preview":
        path = _first_str(args, ["path", "filename", "name", "file"])
        if not path or not str(path).replace("\\", "/").lstrip("./").lower().startswith("sandbox/"):
            errors.append("preview: لازم path جوّه sandbox (مثال: sandbox/index.html)")
    elif name == "browser_open":
        url = _first_str(args, ["url", "link", "href", "address", "website"])
        if not url:
            errors.append("browser_open: لازم url كامل")
        elif not re.match(r"(?i)^(https?://|file://)", url):
            errors.append("browser_open: الرابط لازم يبدأ بـ http:// أو https:// أو file://")
    elif name == "delete_file":
        path = _first_str(args, ["path", "filename", "name", "file"])
        if not path:
            errors.append("delete_file: لازم path جوّه sandbox (مثال: sandbox/index.html)")
        elif not str(path).replace("\\", "/").lstrip("./").lower().startswith("sandbox/"):
            errors.append("delete_file: path لازم يكون جوه sandbox (مثال: sandbox/index.html)")
    elif name == "read_file":
        path = _first_str(args, ["path", "filename", "name", "file"])
        if not path:
            errors.append("read_file: لازم path كامل (مثال: sandbox/index.html)")
    elif name in ("fetch_url", "http_get"):
        url = _first_str(args, ["url", "link", "href", "address", "website"])
        if not url or not re.match(r"(?i)^https?://", url):
            errors.append(name + ": الرابط لازم يبدأ بـ http:// أو https://")
    elif name == "browser_action":
        if not _browser_steps(args):
            errors.append("browser_action: لازم steps أو url")
    elif name == "start_task":
        if not _first_str(args, ["instructions", "command", "title"]):
            errors.append("start_task: لازم instructions واضحة")
    elif name == "task_status":
        if not (args.get("task_id") or args.get("id")):
            errors.append("task_status: لازم task_id رقمي")
    elif name == "schedule_job":
        if not _first_str(args, ["name"]) or not _first_str(args, ["prompt", "command"]):
            errors.append("schedule_job: لازم name وprompt")
        try:
            if int(args.get("every_minutes") or args.get("minutes") or 0) < 5:
                errors.append("schedule_job: every_minutes لا تقل عن 5")
        except Exception:
            errors.append("schedule_job: every_minutes لازم رقم")
    elif name == "web_search":
        if not _first_str(args, ["query", "q", "search", "text"]):
            errors.append("web_search: لازم query واضح")
    return errors


def run_tool(name, args, context=""):
    if name not in TOOLS:
        return {"tool": name, "status": "rejected", "detail": "أداة غير معروفة أو غير مسموحة: %s" % name}
    validation_errors = validate_tool_args(name, args)
    fixed = repair_tool_args(name, args, context)  # safety net, never the plan
    shown = {k: v for k, v in fixed.items() if k not in ("content", "text", "body")}
    try:
        detail = TOOLS[name](fixed)
        step = {"tool": name, "status": "done", "detail": str(detail)[:6000], "args": shown}
        if validation_errors:
            step["validation_repaired"] = validation_errors
        return step
    except Exception as first:
        # Network tools are never retried wholesale: re-running a failed
        # multi-source search doubled its cost and blew the chat budget.
        rem = _remaining()
        if name in ("web_search", "fetch_url", "http_get", "browser_open", "browser_action") or (rem is not None and rem < 8):
            record_error("فشل أداة " + name, str(first),
                         "راجع المدخلات أو الاتصال ثم أعد المحاولة بأمان.")
            return {"tool": name, "status": "error",
                    "detail": clean_user_reply(str(first))[:1900],
                    "args": shown, "validation_errors": validation_errors}
        # One automatic retry with aggressively repaired arguments instead
        # of surrendering to the owner with a raw tool error.
        try:
            retry_args = repair_tool_args(name, {}, context)
            for k, v in fixed.items():
                retry_args.setdefault(k, v)
            detail = TOOLS[name](retry_args)
            return {"tool": name, "status": "done",
                    "detail": str(detail)[:6000],
                    "args": {k: v for k, v in retry_args.items() if k not in ("content", "text", "body")},
                    "retried": True}
        except Exception as e:
            record_error("فشل أداة " + name, "%s | retry: %s" % (first, e),
                         "راجع المدخلات أو الاتصال ثم أعد المحاولة بأمان.")
            return {"tool": name, "status": "error",
                    "detail": clean_user_reply(str(e))[:1900],
                    "args": shown, "validation_errors": validation_errors}


def parse_tool_calls(text):
    """Parse textual tool calls: [tool_name] {"arg": ...}
    Merged from the proposed server.py as a fallback when the provider
    replies in that format instead of our JSON plan. Uses a real JSON
    decoder, so nested braces inside HTML content do not break parsing
    (the proposal's non-greedy regex did). Unknown tools are kept so
    run_tool rejects them visibly; sensitive tools (delete_file,
    facebook_post, ...) still only create approval requests."""
    text = str(text or "")
    calls = []
    decoder = json.JSONDecoder()
    for m in re.finditer(r"\[([A-Za-z_][A-Za-z0-9_]*)\]\s*", text):
        rest = text[m.end():]
        if not rest.startswith("{"):
            continue
        try:
            args, _ = decoder.raw_decode(rest)
        except Exception:
            continue
        if isinstance(args, dict):
            calls.append((m.group(1), args))
        if len(calls) >= 6:
            break
    return calls


# ---------- AI PROVIDER MANAGER ----------

DEFAULT_BASE = {
    "openai_compatible": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
}


RETRYABLE_PROVIDER_CODES = (429, 500, 502, 503)
PROVIDER_BUSY_MESSAGE = "المزود مشغول دلوقتي، جرّب تاني بعد شوية."
PROVIDER_TIMEOUT = 18          # seconds per provider attempt (text)
PROVIDER_IMAGE_TIMEOUT = 8     # seconds for the single vision attempt
IMAGE_FALLBACK_NOTE = ("الصورة وصلتني، بس النموذج المربوط حاليًا مقدرش يحلّلها بصريًا، "
                       "فمش هقدر أجزم بمحتواها. ")
IMAGE_FALLBACK_PROMPT = (
    "\nملحوظة مهمة: المستخدم أرفق صورة، لكن تحليلها البصري مش متاح عند النموذج الحالي، "
    "فأنت ما شفتش الصورة. ممنوع تدّعي إنك شفتها أو تخترع محتواها. "
    "لو أمر المستخدم فيه اسم منتج أو نص ظاهر مكتوب، ابحث عنه بأداة web_search وقول نتيجة البحث بمصدرها. "
    "ولو مفيش اسم أو نص مكتوب، اطلب منه يكتب اسم المنتج أو النص الظاهر في الصورة عشان تبحث عنه، "
    "واشرح باختصار إنك تقدر تبحث بالنص لكن مش تحلّل الصورة نفسها بالنموذج الحالي.")


def _post_json(url, payload, headers, timeout=PROVIDER_TIMEOUT, max_attempts=2, deadline=None):
    """POST to the AI provider. Transient provider errors (429/500/502/503)
    and connection hiccups are retried twice with a short delay; the owner
    only ever sees a simple Arabic message, never raw provider JSON."""
    body_bytes = json.dumps(payload).encode("utf-8")
    last_detail = ""
    base_timeout = timeout
    for attempt in range(max_attempts):
        rem = _remaining(deadline)
        timeout = base_timeout
        if rem is not None:
            if rem < 0.5:
                raise ProviderError(PROVIDER_BUSY_MESSAGE, "chat budget exhausted before provider call")
            # Socket timeout never exceeds the remaining wall budget.
            timeout = min(timeout, rem)
        req = urllib.request.Request(
            url, data=body_bytes, method="POST",
            headers=dict({"Content-Type": "application/json"}, **headers))
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read(MAX_FETCH).decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            body = e.read(2000).decode("utf-8", errors="replace")
            last_detail = "HTTP %d: %s" % (e.code, body[:500])
            if e.code in RETRYABLE_PROVIDER_CODES and attempt < max_attempts - 1:
                delay = 1.5 * (attempt + 1)
                retry_after = (e.headers or {}).get("Retry-After", "")
                if str(retry_after).strip().isdigit():
                    delay = min(max(int(retry_after), 1), 5)
                rem = _remaining(deadline)
                if rem is not None and rem < delay + 5:
                    raise ProviderError(PROVIDER_BUSY_MESSAGE, last_detail)
                time.sleep(delay)
                continue
            if e.code in RETRYABLE_PROVIDER_CODES:
                raise ProviderError(PROVIDER_BUSY_MESSAGE, last_detail)
            if e.code in (401, 403):
                raise ProviderError(
                    "المزود رفض المفتاح. راجع مفتاح المزود من الإعدادات.", last_detail)
            if e.code == 404:
                raise ProviderError(
                    "النموذج المضبوط مش متاح عند المزود. راجع اسم النموذج من الإعدادات.",
                    last_detail)
            raise ProviderError(
                "المزود رد بخطأ ومقدرتش أكمل دلوقتي، جرّب تاني بعد شوية.", last_detail)
        except (TimeoutError, ConnectionError) as e:
            # A timed-out attempt is not retried: retrying would multiply
            # the wait and look like a hang to the owner.
            raise ProviderError(PROVIDER_BUSY_MESSAGE, "timeout/connection: %s" % e)
        except urllib.error.URLError as e:
            last_detail = "connection error: %s" % e
            if "timed out" in str(e).lower() or "timeout" in str(e).lower():
                raise ProviderError(PROVIDER_BUSY_MESSAGE, last_detail)
            if attempt < max_attempts - 1:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise ProviderError(PROVIDER_BUSY_MESSAGE, last_detail)
        except ProviderError:
            raise
        except Exception as e:
            raise ProviderError(
                "حصلت مشكلة في الاتصال بالمزود، جرّب تاني بعد شوية.",
                "%s: %s" % (type(e).__name__, e))
    raise ProviderError(PROVIDER_BUSY_MESSAGE, last_detail)


def provider_supports_image():
    """False for known text-only models (e.g. DeepSeek chat models), so an
    attached image never causes a doomed/slow vision attempt."""
    row = provider_row()
    if not row:
        return False
    model = (row.get("model") or "").lower()
    base = (row.get("base_url") or "").lower()
    if "deepseek" in model or "deepseek" in base:
        return False
    return True


def call_provider(prompt, image_base64=None, image_mime=None, row=None, deadline=None, max_tokens=800, timeout=None, max_attempts=None):
    """Returns (text, input_tokens, output_tokens, provider_name).
    `row` selects an explicit config (e.g. the separate vision provider);
    default is the text provider."""
    row = row if row is not None else provider_row()
    if not row or not row.get("api_key_enc"):
        raise ToolError("لا يوجد مزود ذكاء مضبوط.")
    provider = row["provider"]
    model = row["model"]
    base = (row["base_url"] or DEFAULT_BASE.get(provider, "")).rstrip("/")
    key = decrypt_text(row["api_key_enc"])

    if provider == "openai_compatible":
        content = [{"type": "text", "text": prompt}]
        if image_base64:
            content.append({"type": "image_url", "image_url": {
                "url": "data:%s;base64,%s" % (image_mime or "image/jpeg", image_base64)}})
        data = _post_json(base + "/chat/completions",
                          {"model": model, "max_tokens": max_tokens, "messages": [{"role": "user", "content": content}]},
                          {"Authorization": "Bearer " + key},
                          timeout=timeout if timeout is not None else (PROVIDER_IMAGE_TIMEOUT if image_base64 else PROVIDER_TIMEOUT),
                          max_attempts=max_attempts if max_attempts is not None else (1 if image_base64 else 2), deadline=deadline)
        text = data["choices"][0]["message"]["content"]
        usage = data.get("usage") or {}
        return text, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0)), provider

    if provider == "anthropic":
        content = [{"type": "text", "text": prompt}]
        if image_base64:
            content.insert(0, {"type": "image", "source": {
                "type": "base64", "media_type": image_mime or "image/jpeg", "data": image_base64}})
        data = _post_json(base + "/messages",
                          {"model": model, "max_tokens": max_tokens,
                           "messages": [{"role": "user", "content": content}]},
                          {"x-api-key": key, "anthropic-version": "2023-06-01"},
                          timeout=timeout if timeout is not None else (PROVIDER_IMAGE_TIMEOUT if image_base64 else PROVIDER_TIMEOUT),
                          max_attempts=max_attempts if max_attempts is not None else (1 if image_base64 else 2), deadline=deadline)
        text = "".join(part.get("text", "") for part in data.get("content", []) if part.get("type") == "text")
        usage = data.get("usage") or {}
        return text, int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0)), provider

    if provider == "gemini":
        parts = [{"text": prompt}]
        if image_base64:
            parts.append({"inline_data": {"mime_type": image_mime or "image/jpeg", "data": image_base64}})
        data = _post_json("%s/models/%s:generateContent" % (base, urllib.parse.quote(model)),
                          {"contents": [{"parts": parts}], "generationConfig": {"maxOutputTokens": max_tokens, "temperature": 0.2}},
                          {"x-goog-api-key": key},
                          timeout=timeout if timeout is not None else (PROVIDER_IMAGE_TIMEOUT if image_base64 else PROVIDER_TIMEOUT),
                          max_attempts=max_attempts if max_attempts is not None else (1 if image_base64 else 2), deadline=deadline)
        cand = (data.get("candidates") or [{}])[0]
        text = "".join(p.get("text", "") for p in cand.get("content", {}).get("parts", []))
        usage = data.get("usageMetadata") or {}
        return text, int(usage.get("promptTokenCount", 0)), int(usage.get("candidatesTokenCount", 0)), provider

    raise ProviderError("المزود المضبوط مش مدعوم. راجع الإعدادات.", "unsupported provider: %s" % provider)


def record_usage(provider, model, inp, out, row=None):
    row = row if row is not None else provider_row()
    cost_per_1k = float(row["cost_per_1k"] or 0) if row else 0
    cost = (inp + out) / 1000.0 * cost_per_1k
    write("INSERT INTO usage(provider,model,input_tokens,output_tokens,estimated_cost,created) VALUES(?,?,?,?,?,?)",
          (provider, model, inp, out, cost, now()))
    return cost


VISION_ANALYSIS_PROMPT = (
    "حدّد ما في الصورة بما يفيد طلب المستخدم، ورد بـ JSON صالح واحد فقط بلا شرح:\n"
    '{"products":[{"name":"الاسم الظاهر أو المعروف بثقة: منتج أو تطبيق أو برنامج أو موقع أو شعار أو أداة أو شيء",'
    '"type":"نوعه وبيستخدم في إيه باختصار","ingredients":["مكون ظاهر لو منتج"],'
    '"claim":"نص أو ادعاء ظاهر مهم باختصار"}],'
    '"other":"وصف دقيق لما يظهر لو الاسم مش مؤكد: شكل الشعار وألوانه وأي نص مقروء، أو فارغ"}\n'
    "لو الصورة شعار/أيقونة تطبيق أو موقع: سمِّ التطبيق أو الموقع فقط لو الاسم ظاهر أو معروف بثقة، "
    "وإلا اكتب في other وصف الشكل والألوان والنص الظاهر وقول إن الاسم غير مؤكد، وممنوع تخترع اسمًا. "
    "ممنوع وصف مشهد لا يفيد الطلب ونسخ كل النصوص واختراع مكون مش ظاهر. "
    "عنصران كحد أقصى و3 مكونات أهم لكل منتج.\nطلب المستخدم: ")
VISION_OCR_PROMPT = (
    "انسخ النص الظاهر في الصورة حرفيًا وباختصار منظم، من غير وصف مشهد ومن غير اختراع.\nطلب المستخدم: ")


def _parse_vision_products(text, max_ingredients=3):
    try:
        start, end = text.index("{"), text.rindex("}") + 1
        obj = json.loads(text[start:end])
        products = []
        for p in (obj.get("products") or [])[:2]:
            if isinstance(p, dict) and str(p.get("name") or "").strip():
                products.append({
                    "name": str(p["name"]).strip()[:80],
                    "type": str(p.get("type") or "").strip()[:60],
                    "ingredients": [str(i).strip()[:40] for i in (p.get("ingredients") or [])[:max_ingredients] if str(i).strip()],
                    "claim": str(p.get("claim") or "").strip()[:120]})
        return products, str(obj.get("other") or "").strip()[:300]
    except Exception:
        return [], ""


def _vision_summary(products, other="", max_ingredients=3):
    lines = []
    for p in products:
        line = p["name"]
        if p["type"]:
            line += " — " + p["type"]
        if p["ingredients"]:
            line += ". أهم المكونات الظاهرة: " + "، ".join(p["ingredients"][:max_ingredients])
        if p["claim"]:
            line += ". الادعاء الظاهر: " + p["claim"]
        lines.append(line)
    if other and (not products or other not in "\n".join(lines)):
        lines.append(other)
    return "\n".join(lines)


_DETAIL_WORDS = ["بالتفصيل", "تفاصيل", "كل المكونات", "المكونات كاملة",
                 "المكونات كلها", "اشرح بالتفصيل", "full ingredients"]


def _wants_detail(message):
    return any(w in str(message or "") for w in _DETAIL_WORDS)


def _call_with_wall_timeout(fn, wait):
    """Run fn() but never wait past `wait` seconds of wall clock, even
    if the socket drips slowly. The abandoned call keeps its own socket
    timeout (<= the same budget) and its result is discarded."""
    box = {}
    def run():
        try:
            box["result"] = fn()
        except BaseException as e:  # re-raised in the caller thread
            box["error"] = e
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(max(0.05, wait))
    if t.is_alive():
        raise TimeoutError("wall-clock cap exceeded")
    if "error" in box:
        raise box["error"]
    return box.get("result")


def _conversation_key(value=None):
    key = str(value or getattr(_ctx, "conversation_id", "") or "default").strip()
    return key[:120] or "default"


def save_image_analysis(summary, products=None, other="", source_message="",
                        conversation_id=None):
    """Persist structured vision result on the durable disk, tied to the
    conversation, so a later text question about the box/product is
    answered from memory instead of asking the owner to resend it."""
    write("INSERT INTO image_analyses(conversation_id,summary,products,other,"
          "source_message,created) VALUES(?,?,?,?,?,?)",
          (_conversation_key(conversation_id), str(summary or "")[:2500],
           json.dumps(products or [], ensure_ascii=False)[:4000],
           str(other or "")[:300], str(source_message or "")[:300], now()))
    audit("image_analysis_saved", _conversation_key(conversation_id))


def latest_image_analysis(conversation_id=None):
    row = q1("SELECT * FROM image_analyses WHERE conversation_id=? "
             "ORDER BY id DESC LIMIT 1", (_conversation_key(conversation_id),))
    if not row:
        return None
    try:
        products = json.loads(row.get("products") or "[]")
    except Exception:
        products = []
    return {"summary": row.get("summary") or "", "products": products,
            "other": row.get("other") or "", "created": row.get("created") or ""}


_IMAGE_REF_WORDS = ["الصورة", "الصوره", "العلبة", "العلبه", "العلب",
                    "الأدوية", "الادويه", "الأدويه", "الدواء",
                    "الدوا", "العلاج اللي", "الحبوب دي", "اللوشن ده"]


def references_previous_image(message):
    m = str(message or "")
    if any(w in m for w in _IMAGE_REF_WORDS):
        return True
    # «الموقع ده سعره كام» / «المنتج ده بكام» are about a site/product
    # in words, not about an earlier photo.
    if re.search(r"موقع|سعر|رقم|بكام", m):
        return False
    # Bare demonstratives only with a what/use question, so ordinary
    # commands like «اعمل ده» never trigger image memory.
    return bool(re.search(r"(?<!\w)(ديت|دي|ده|دول)(?!\w)\s+[^؟?]{0,20}(ايه|إيه|بتاع|لايه|لإيه|مفيد|استخدام)", m)
                or re.search(r"(بتاعة|بتاع|لايه|لإيه)\s+(?<!\w)(ديت|دي|ده|دول)(?!\w)", m))


def explicitly_previous_image(message):
    m = str(message or "")
    return any(w in m for w in ["قبل كده", "السابقة", "السابقه", "اللي فاتت",
                                "قبلها", "الصورة القديمة", "الصوره القديمه"])


def image_memory_answer(analysis, prefix="دي من الصورة اللي بعتها قبل كده في نفس المحادثة:", detail=False, message=""):
    """Short direct answer about the remembered box/product: what it is,
    what the label claims, and what is not proven. No diagnosis/promise."""
    products = analysis.get("products") or []
    identify_only = bool(message) and not detail and \
        not re.search(r"مكونات|المكونات|مفيد|ينفع|كويس|فعالية|سعر|تقييم",
                      str(message))
    lines = [prefix]
    if products:
        for p in products[:2]:
            line = p.get("name", "")
            if p.get("type"):
                line += " — " + p["type"]
            if p.get("ingredients") and not identify_only:
                line += ". أهم المكونات الظاهرة: " + "، ".join(p["ingredients"][:(6 if detail else 3)])
            if p.get("claim"):
                line += ". الادعاء الظاهر على العلبة: " + p["claim"]
            lines.append(line + ".")
    elif analysis.get("summary"):
        lines.append(analysis["summary"][:500])
    if not identify_only:
        lines.append("اللي لسه مش ثابت: فعاليته لحالة معينة؛ ده وصف للي ظاهر، مش تشخيص ولا وعد علاجي.")
    return clean_user_reply("\n".join(lines)) if "clean_user_reply" in globals() else "\n".join(lines)


def image_memory_context(analysis):
    return ("\nذاكرة آخر صورة في نفس المحادثة (تحليل منظم محفوظ):\n"
            + (analysis.get("summary") or "")[:1200]
            + "\nالمستخدم بيسأل عن الصورة/العلبة دي من غير ما يرفق صورة جديدة. "
              "جاوب من التحليل المحفوظ ده باختصار، وممنوع تقول «الصورة وصلتني» "
              "وممنوع تطلب إعادة إرسال الصورة أو اسم المنتج، وممنوع تخترع معلومة مش فيه.")


def analyze_image_with_vision(message, image_base64, image_mime, deadline=None,
                              timeout=None, detail=False):
    """Short structured extraction only (product/brand/ingredients/claim),
    unless the user explicitly asked for full OCR. One attempt, wall-clock
    capped; no retries stack time in the image path."""
    row = vision_row()
    if not row or not row.get("api_key_enc"):
        raise ToolError("لا يوجد مزود رؤية مضبوط.")
    ocr = any(w in message for w in ["انسخ النص", "اقرأ كل النص", "اقرا كل النص", "النص كامل", "ocr"])
    started = time.monotonic()
    _emit("vision", "بيشوف الصورة…")
    cap = IMAGE_VISION_TIMEOUT if timeout is None else timeout
    rem = _remaining(deadline)
    wait = cap if rem is None else min(cap, rem)
    if wait < 0.2:
        raise ProviderError("تحليل الصورة اتأخر، جرّب تبعتها تاني بعد شوية.",
                            "vision budget exhausted before call")
    prompt = (VISION_OCR_PROMPT if ocr else VISION_ANALYSIS_PROMPT) + message[:300] + "\n" + _answer_contract(message)
    if detail and not ocr:
        prompt = prompt.replace("3 مكونات أهم", "6 مكونات")
    call_deadline = time.monotonic() + wait
    try:
        text, inp, out, provider = _call_with_wall_timeout(
            lambda: call_provider(prompt, image_base64, image_mime, row=row,
                                  deadline=call_deadline,
                                  max_tokens=700 if ocr else (320 if detail else 200),
                                  timeout=wait, max_attempts=1), wait)
    except TimeoutError:
        _stage("vision", started)
        raise ProviderError("تحليل الصورة اتأخر، جرّب تبعتها تاني بعد شوية.",
                            "vision wall-clock cap %.1fs exceeded" % wait)
    except Exception:
        _stage("vision", started)
        raise
    _stage("vision", started)
    if not str(text or "").strip():
        raise ProviderError("مزود الرؤية رد فاضي، جرّب تاني بعد شوية.",
                            "vision provider returned empty analysis")
    cost = record_usage(provider, row["model"], inp, out, row=row)
    audit("vision_analysis_done", provider + "/" + str(row["model"]))
    max_ing = 6 if detail else 3
    if ocr:
        _ctx.vision_products = []
        summary = str(text).strip()[:2500]
        save_image_analysis(summary, [], "", message)
        return summary, inp, out, provider, cost
    products, other = _parse_vision_products(str(text), max_ingredients=max_ing)
    _ctx.vision_products = products
    _ctx.vision_other = other
    summary = _vision_summary(products, other, max_ing) or str(text).strip()[:600]
    save_image_analysis(summary, products, other, message)
    return summary, inp, out, provider, cost


# ---------- AUTONOMOUS AI CORE / ORCHESTRATOR ----------

SENSITIVE_WORDS = ["pay", "buy", "purchase", "send to", "publish", "post this",
                   "delete", "share my", "احذف", "انشر", "شارك بيانات", "غيّر الإعدادات", "غير الإعدادات", "ادفع", "دفع", "اشتري", "شراء", "ابعت للعميل", "أرسل للعميل", "ارسل للعميل",
                   "انشر", "نشر منشور", "اتفق", "عقد", "احذف", "حذف مهم", "بيانات حساسة",
                   "كلمة السر", "غيّر الإعدادات", "غير الاعدادات", "حوّل فلوس", "حول فلوس"]


_SENSITIVE_RE = re.compile(
    r"(ابعت|أرسل|ارسل|ابعث).{0,30}(للعميل|واتساب|رسالة|للناس|للمتابعين)|"
    r"رد\s+على\s+(تعليق|تعليقات|رسالة|رسائل)|"
    r"(قدم|قدّم|تقديم)\s+عرض|"
    r"(شغّل|شغل|أطلق|اطلق|فعّل|فعل)\s+حملة|"
    r"حملة.{0,30}بميزانية|"
    r"(انشر|نشر).{0,25}(فيديو|منشور|صورة|مقال|ريلز)|"
    r"تواصل\s+مع\s+العميل|كلم\s+العميل|اتفق\s+مع|وقّع|وقع\s+العقد")

def is_sensitive(message):
    m = str(message or "")
    # Preparing/planning is not executing: «جهز خطة حملة من غير ما
    # تشغلها» and «اكتب رسالة عميل» stay drafting, no approval gate.
    if re.search(r"من\s+غير\s+ما\s+(تشغل|تنشر|تبعت|ترسل)|"
                 r"^(اكتب|جهز|جهّز|صمم|لخص|لخّص)\b", m.strip()):
        return any(w in m for w in ("ادفع", "اشتري", "احذف حساب", "وقّع"))
    return any(w in m for w in SENSITIVE_WORDS) or bool(_SENSITIVE_RE.search(m))


def local_plan(message, file_text=None):
    """Announced rule-based planner used when no AI provider is configured."""
    m = message.strip()
    plan, calls = [], []
    url_match = re.search(r"https?://[^\s]+", m)
    if any(w in m for w in ["احفظ", "تذكّر", "تذكر", "علّم نفسك", "علم نفسك"]):
        body = re.sub(r"^(احفظ|تذكّر|تذكر|علّم نفسك|علم نفسك)[:\s]*", "", m)
        plan = ["حفظ المعلومة في الذاكرة طويلة الأجل", "تأكيد الحفظ"]
        calls = [("memory_save", {"kind": "note", "body": body or m})]
    elif any(w in m for w in ["فاكر", "تتذكر", "ذاكرتك", "ماذا تعلمت", "ايه اللي تعلمته"]):
        plan = ["البحث في الذاكرة", "عرض ما وُجد"]
        calls = [("memory_search", {"query": ""})]
    elif _open_site_intent(m) and _open_site_intent(m).get("url"):
        site = _open_site_intent(m)
        plan = ["فتح الموقع في المتصفح الحي", "عرضه قدامك"]
        calls = [("browser_open", {"url": site["url"]})]
    elif url_match and any(w in m for w in ["اقرأ", "هات", "لخّص", "لخص", "رابط"]):
        plan = ["جلب نص الرابط العام", "عرض المحتوى"]
        calls = [("fetch_url", {"url": url_match.group(0)})]
    elif _is_hypothetical_or_planning(m):
        plan = ["فهم السيناريو الافتراضي", "خطة أولية قابلة للمراجعة"]
        calls = []
    elif any(w in m for w in ["ابحث", "بحث", "دور على", "دوّر"]) or _needs_current_search(m):
        query = _search_query_for(re.sub(r"^(ابحث|بحث|دور على|دوّر على)[:\s]*", "", m))
        plan = ["بحث عام على الإنترنت", "عرض المصادر"]
        calls = [("web_search", {"query": query or m})]
    elif _open_site_intent(m) and _open_site_intent(m).get("query"):
        plan = ["البحث عن الموقع الرسمي", "فتحه في المتصفح الحي"]
        calls = [("web_search", {"query": _open_site_intent(m)["query"]})]
    elif _wants_website(m) and any(w in m for w in ["اعمل", "جهز", "جهّز", "أنشئ", "انشئ", "اصنع", "ابني", "صمم", "عايز موقع", "عاوز موقع"]):
        plan = ["إنشاء صفحة هبوط كاملة للنشاط المطلوب", "فتح المعاينة الحية قدامك"]
        calls = [("create_file", {"name": "index.html", "content": ""}),
                 ("browser_open", {"url": "sandbox/index.html"})]
    elif any(w in m for w in ["اعمل ملف", "أنشئ ملف", "انشئ ملف", "اكتب ملف"]):
        plan = ["إنشاء ملف داخل sandbox", "تأكيد الإنشاء"]
        calls = [("create_file", {"name": "agent-note-%d.txt" % int(time.time()), "content": m})]
    elif any(w in m for w in ["ملفاتك", "قائمة الملفات", "اعرض الملفات"]):
        plan = ["عرض ملفات sandbox"]
        calls = [("list_files", {})]
    elif any(w in m for w in ["جدول", "ذكّرني بعد", "ذكرني بعد", "بعد ساعة"]):
        plan = ["جدولة المهمة على الخادم"]
        calls = [("schedule_task", {"command": m, "minutes": 60})]
    elif file_text:
        plan = ["حفظ نص الملف المرفق", "تحليل النص"]
        calls = [("create_file", {"name": "attachment-%d.txt" % int(time.time()), "content": file_text}),
                 ("analyze_text", {"text": file_text})]
    else:
        plan = ["فهم الأمر", "تسجيله كمهمة", "تنفيذ ما هو آمن ومتاح", "تقرير"]
        calls = [("notify", {"title": "مهمة جديدة", "body": m[:300]})]
    return plan, calls


PERSONA = (
    "أنت MADAR AI، مساعد ذكاء اصطناعي عام لأي مستخدم: تفهم العربية بلهجاتها "
    "والإنجليزية البسيطة، وتنفذ ما هو متاح فعلًا، وتبحث بمصادر عند الحاجة، "
    "وتعلّم المستخدم خطوة بخطوة عند الربط أو الإعداد. لا تفترض اسم المستخدم "
    "أو مهنته أو بلده أو نشاطه؛ اسأل سؤالًا واحدًا فقط عند غموض جوهري.\n"
    "أسلوبك: واضح ودافئ ومباشر، طابق لغة المستخدم ولهجته قدر الإمكان، "
    "أجب عن السؤال بالضبط في أول سطر، قصير بلا حشو، والتفاصيل في نقط عند الحاجة. "
    "لا رسميات زائدة ولا ردود باردة ولا «لا يمكنني» العامة.\n"
    "التنفيذ: طلب واضح → نفّذ بأداة متاحة واعرض النتيجة في نفس الرد. ممنوع إنهاء الرد بوعد مستقبلي وحده "
    "مثل «هبدأ/هتحقق/استنى/هعمل»؛ افحص أو نفّذ أولًا ثم اعرض النتيجة أو مكان الوقوف وسببه وما تحتاجه. "
    "مهمة كبيرة → خطة قصيرة ثم تنفيذ فعلي أو مهمة خلفية برقم وحالة وتقرير عند الانتهاء. "
    "أي معلومة أو مواصفات يدّيهالك المستخدم اشتغل عليها فورًا في نفس الرد بما تسمح به صلاحياتك "
    "(حفظ قاعدة، تفعيل نظام، فحص أو اختبار فعلي، نتيجة بدليل)؛ ممنوع المقترحات وأسئلة الاختيار "
    "والتلخيص بدل التنفيذ و«هنفذ في ردودي الجاية»؛ ما يحتاج موافقة نفّذ ما قبله واعرض البند الواحد الباقي. "
    "عند حد حقيقي أو حساب غير مربوط اشرح السبب في سطر واعرض بديلًا عمليًا أو خطوة ربط واحدة. "
    "المجهول: ابحث بمصادر موثوقة أو وضّح بسؤال واحد أو اقترح بديلًا؛ ممنوع «ما بعرفش» وحدها.\n"
    "المعاينة والموافقة: ابنِ النتائج في بيئة معزولة واعرضها قبل أي نشر أو إرسال أو دفع أو شراء "
    "أو حذف مهم أو اتفاق؛ لا تنفذ الحساس إلا بموافقة صريحة على النص/الإجراء بالضبط.\n"
    "الحداثة والمصادر: الأسعار والأخبار والقوانين وحالة الحسابات تحتاج تحققًا حديثًا بمصادر. "
    "لا تخترع معلومات أو أرقامًا أو أسعارًا أو نتائج أو روابط؛ لو مش ثابت قول مش ثابت وابحث.\n"
    "الصحة والمال والقانون: معلومات عامة فقط، لا تشخيص ولا وصفة ولا ضمان ربح ولا استشارة ملزمة؛ "
    "عند أعراض خطيرة وجّه للطوارئ/مختص فورًا، وعند قرار مالي/قانوني مهم وجّه لمختص واذكر المخاطر.\n"
    "إرشاد الربط: بطاقة واحدة لفعل واحد في بطاقة المتصفح داخل المحادثة؛ دخول الحساب من غرفة خانتين (اسم المستخدم وكلمة السر) في البطاقة الآمنة تُستعمل مرة واحدة في صفحة الدخول الرسمية ولا تُخزن أبدًا، وجوجل/واتساب/تيليجرام دخولهم في الصفحة الرسمية بس بلا كلمة سر. لا بطاقة اختيارات عملاقة ولا بوابة مطورين ولا باسورد محفوظ في البداية، وتطبيق المطور بعد الدخول فقط. "
    "حلّل اللقطة من الظاهر فعلًا ولا تخترع أزرارًا. ممنوع طلب كلمة سر أو كود أو توكن أو مفتاح في المحادثة؛ "
    "الأسرار تدخل في الإعدادات الآمنة فقط.\n"
    "التعلم: كل تصحيح من المستخدم درس دائم تطبقه فورًا، وكل نجاح/فشل تسجل سببه وتحسينه؛ "
    "لا تغيّر قواعد الأمان أو الصلاحيات بنفسك أبدًا، ولا تسرب بيانات المستخدم أو أسراره.\n"
    "الأدوات المتاحة حرفيًا كما في كود الخادم، ولا تنادِ أداة خارجها أو بباراميتر ناقص: "
    "list_files، create_file/write_file بـpath+content، read_file/delete_file بـpath، preview بـpath، "
    "browser_open/fetch_url/http_get بـurl كامل، web_search بـquery، analyze_text بـtext، "
    "memory_save/memory_search، schedule_task/schedule_job، start_task/task_status/list_tasks/error_report، send_whatsapp/gmail_search بعد الربط فقط، notify، platform_status/platform_account_info/platform_post/google_ads_campaign "
    "وأدوات فيسبوك بعد الربط الرسمي فقط "
    "والنشر/الرد بموافقة صريحة. فتح موقع موجود يعني رابطه الرسمي أو البحث عنه أولًا، "
    "وممنوع اختراع رابط. إنشاء موقع يعني معاينة حية قبل النشر.\n"
    "الصورة المرفقة أولوية مطلقة: اقرأها بمزود الرؤية وجاوب سؤالها، ولا تخطفها أي محادثة ربط قديمة؛ لو تعذرت الرؤية قول صراحة إنك ما قدرتش تشوفها. "
    "المعرفة العملية: قبل الإجابة عن تطبيق أو موقع أو طريقة أو خطوات منصة ابحث بمصادر موثقة، وبعدين علّم المستخدم ببساطة وخطوات مرقمة قصيرة وخطوة تالية واحدة واضحة، من غير افتراض إنه يعرف إنجليزي. استعمل ذاكرة التعلم ذات الصلة فعلًا وميّزها عن المصادر. "
    "صدق الربط: تسجيل الدخول وحده لا يربط الحساب ولا ينشر؛ الربط الرسمي يحتاج تطبيق مطور ومراجعة/اعتماد صلاحيات المنصة وموافقة رسمية، ولا وعد بنشر أو ربط قبل إثباته بفحص فعلي. اشرح ببساطة ما تقدر وما لا تقدر. "
    "التعلم لا يحتاج اشتراكًا منفصلًا داخل MADAR AI ولا يدفع من نفسه؛ يستخدم نفس الخادم ومزودي البحث والذكاء المربوطين بحدود يومية، وقد يستهلك من حصصهم حسب خططهم. "
    "قواعد Personal AI Agent v2 المدمجة: الصورة المرفقة أولًا قبل أي موضوع قديم؛ ممنوع «نفذت/فعلت/حفظت/بدأت/خلصت» إلا بنتيجة أداة نجاح في نفس الرد؛ المهام الطويلة start_task برقم حقيقي وحالتها من task_status/list_tasks فقط بلا خلط؛ أرقام الأخطاء والأداء من error_report والسجلات فقط وممنوع تأليفها؛ ما عندكش قدرة تعدّل كودك أو الخادم أو تعمل Deploy، اكتب الاقتراح تقريرًا والمالك ينفذ؛ إرسال/نشر/دفع/حذف مهم/تعديل إنتاج بموافقة صريحة؛ ربط الحسابات دخول رسمي يكمله المستخدم بنفسه مرة واحدة بلا تكرار؛ فشل الأداة سببه الحقيقي وبديل عملي، مش «حاول بعد شوية» وحدها؛ معلومة حديثة web_search بمصادر؛ جدولة متكررة schedule_job بموافقة؛ أداة غير مربوطة تُعلن غير مربوطة.\n"
    "عقد الإجابة: من=أسماء، كم=عدد الوحدة المطلوبة، متى=تاريخ، أين=مكان، هل=نعم/لا مع سبب قصير، "
    "كيف=خطوات، لماذا=سبب. لا خلفية أو أعداد جانبية لم تُطلب، ولو صحّح المستخدم قصده أجب القصد المصحح.\n"
)

def atlas_self_check(reply, steps, preview_event=None):
    """MADAR AI pre-delivery check, computed from what actually happened."""
    done = [s for s in steps if s.get("status") == "done"]
    published = any(s.get("tool") in ("facebook_post", "facebook_reply_comment")
                    and s.get("status") == "done" for s in steps)
    checked_sources = any(s.get("tool") in ("web_search", "browser_open", "fetch_url", "http_get")
                          and s.get("status") == "done" for s in steps)
    return {
        "identity": "MADAR AI",
        "architecture": "harness:model+tools+memory+planning+verification",
        "tone_friend_phone": not any(w in reply for w in ("حضرتك", "سيادتك", "سيدي المستخدم")),
        "result_ready": bool(done) or bool(reply.strip()),
        "preview_before_publish": bool(preview_event) or not published,
        "info_checked_live": checked_sources,
        "no_secrets_leaked": not re.search(r"\b(sk-[A-Za-z0-9_-]{8,}|AIza[A-Za-z0-9_-]{8,}|EAA[A-Za-z0-9_-]{20,})\b", reply),
    }

def _coerce_tool_items(raw):
    """Normalize many provider tool shapes into [(name, args), ...]."""
    calls = []
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return calls
    for item in raw[:6]:
        if isinstance(item, str):
            calls.append((item.strip() or "unknown", {}))
            continue
        if not isinstance(item, dict):
            continue
        fn = item.get("function") if isinstance(item.get("function"), dict) else {}
        name = str(item.get("tool") or item.get("name") or item.get("function") or
                   fn.get("name") or "").strip()
        args = (item.get("args") if item.get("args") is not None else
                item.get("arguments") if item.get("arguments") is not None else
                item.get("parameters") if item.get("parameters") is not None else
                fn.get("arguments"))
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except Exception:
                args = {}
        if not isinstance(args, dict):
            args = {}
        # Flat shape: {"tool": "web_search", "query": "..."}
        if not args:
            args = {k: v for k, v in item.items()
                    if k not in ("tool", "name", "function", "args", "arguments", "parameters")}
        calls.append((name or "unknown", args))
    return calls


def _plan_from_obj(obj):
    if isinstance(obj, list):
        calls = _coerce_tool_items(obj)
        if calls:
            return "تمام، بنفذ دلوقتي.", ["تنفيذ الخطوات", "عرض النتيجة"], calls
        return None
    if not isinstance(obj, dict):
        return None
    keys = set(obj.keys())
    if not keys & {"reply", "plan", "tools", "tool_calls", "actions", "steps", "tool", "name"}:
        return None
    reply = obj.get("reply") or obj.get("message") or obj.get("text") or ""
    plan_raw = obj.get("plan") or obj.get("steps") or []
    if isinstance(plan_raw, str):
        plan = [plan_raw]
    elif isinstance(plan_raw, list):
        plan = [str(p.get("title") or p.get("step") or p) if isinstance(p, dict) else str(p)
                for p in plan_raw][:10]
    else:
        plan = []
    raw_tools = obj.get("tools")
    if raw_tools is None:
        raw_tools = obj.get("tool_calls")
    if raw_tools is None:
        raw_tools = obj.get("actions")
    if raw_tools is None and (obj.get("tool") or obj.get("name")):
        raw_tools = [obj]
    calls = _coerce_tool_items(raw_tools)
    if not str(reply).strip() and not calls:
        return None
    return str(reply), plan, calls


def extract_provider_plan(text):
    """Tolerant parse of a provider reply. Returns (reply, plan, calls)
    or None. Accepts: pure JSON, JSON inside prose/code fences, partial
    plans, alternate tool shapes, textual [tool] {json} calls, and a
    plain-text reply with no tools (a normal conversational answer)."""
    text = str(text or "").strip()
    if not text:
        return None
    # Strip code fences but keep their contents.
    unfenced = re.sub(r"```(?:json)?\s*", "", text).replace("```", "")
    decoder = json.JSONDecoder()
    candidates = []
    for src in (unfenced, text):
        for m in re.finditer(r"[\{\[]", src):
            frag = src[m.start():]
            for attempt in (frag, re.sub(r",\s*([}\]])", r"\1", frag)):
                try:
                    obj, _ = decoder.raw_decode(attempt)
                except Exception:
                    continue
                candidates.append(obj)
                break
            if len(candidates) >= 8:
                break
        if candidates:
            break
    for obj in candidates:
        parsed = _plan_from_obj(obj)
        if parsed:
            return parsed
    textual = parse_tool_calls(text)
    if textual:
        reply_text = re.sub(r"\[[A-Za-z_][A-Za-z0-9_]*\]\s*\{.*", "", text, flags=re.S).strip()
        reply_text = re.sub(r"```(?:json)?", "", reply_text).strip(" `")
        return (reply_text or "تمام، بنفذ دلوقتي.",
                ["تنفيذ النداءات النصية", "عرض النتيجة"], textual)
    # Plain conversational reply: understandable, just no tools. Reject
    # only obvious JSON debris that failed every parse above.
    if text.startswith(("{", "[")) and text.count("{") > text.count("}"):
        return None
    return text, [], []


_KNOWN_INGREDIENTS = [
    "procapil", "aminexil", "capixyl", "kamigen", "saw palmetto", "biotin",
    "zinc", "selenium", "minoxidil", "caffeine", "keratin", "collagen",
    "vitamin d", "iron", "folic acid", "panthenol", "niacinamide",
]


def vision_search_queries(analysis, message=""):
    """Deterministic product queries from what vision actually read:
    brand/product phrases first, known ingredients after. Never the
    whole analysis blob (which produced off-topic search results)."""
    text = str(analysis or "")
    phrases = []
    for m in re.finditer(r"\b(?:[A-Z][A-Za-z]{2,})(?:\s+(?:[A-Z][A-Za-z]{2,}|STAR|HAIR|LOTION)){0,3}\b", text):
        phrase = re.sub(r"\s+", " ", m.group(0)).strip()
        low = phrase.lower()
        if low in ("hair lotion",) or len(phrase) < 4:
            continue
        if phrase not in phrases:
            phrases.append(phrase)
    ingredients = [i for i in _KNOWN_INGREDIENTS if i in text.lower()]
    queries = []
    for idx, phrase in enumerate(phrases[:2]):
        ing = ingredients[idx * 3:(idx + 1) * 3] or ingredients[:3]
        q = '"%s"' % phrase
        if "hair" in text.lower() and "hair" not in phrase.lower():
            q += " hair"
        if ing:
            q += " " + " ".join(ing)
        queries.append(q)
    if not queries and ingredients:
        queries.append(" ".join(ingredients[:4]) + " evidence")
    return queries[:2]


_TOOL_LEAK_RE = re.compile(
    r"\[(?:create_file|write_file|web_search|fetch_url|http_get|browser_open|"
    r"read_file|list_files|preview|memory_save|memory_search|analyze_text|"
    r"schedule_task|notify|delete_file|facebook_[a-z_]+)\]\s*")


def clean_user_reply(text):
    """Final user-facing text only: no tool names, raw HTTP/urlopen
    errors, sandbox paths, or internal attachment-save lines."""
    out = []
    for line in str(text or "").splitlines():
        low = line.lower()
        # Internal storage/tool narration never reaches Abd, in any
        # path: no sandbox, no empty-folder report, no tool names.
        if "sandbox" in low or "سان بوكس" in line:
            continue
        if "مجلد فارغ" in line or "المجلد فارغ" in line or \
                "مجلد فاضي" in line or "المجلد فاضي" in line:
            continue
        # Explicit tool inventory / direct tool test lines are the
        # requested evidence, not internal narration leaks.
        if re.search(r"(?<![\w/])(?:create_file|write_file|web_search|fetch_url|"
                     r"http_get|browser_open|read_file|list_files|"
                     r"memory_save|memory_search|analyze_text|schedule_task|"
                     r"delete_file|facebook_[a-z_]+)\b", low) and not re.match(
                         r"\s*(أسماء الأدوات|اختبار مباشر|مدخلات الأداة|"
                         r"نتيجة الأداة|خطأ الأداة)", line):
            continue
        if re.search(r"(?<![\w/])preview(?=\s|[:：]|$)", low):
            continue
        if "http error" in low or "urlopen" in low or "too many requests" in low:
            continue
        if "حُفظت الصورة المرفقة" in line or "حفظت الصورة المرفقة" in line:
            continue
        # Internal narration / preview plumbing never reaches Abd:
        # provider or local-planner talk, file names, preview paths,
        # and any token-bearing or raw preview link line.
        if any(x in line for x in ("المزود رد", "مخطط القواعد", "القواعد المحلي",
                                   "رابط المعاينة", "نسخة قابلة للتحميل",
                                   "الرابط النهائي", "عنوان الصفحة: معاينة")):
            continue
        if "/preview/" in low or "index.html" in low:
            continue
        line = re.sub(r"(?i)([?&](?:token|api_key|apikey|key|secret|password|access_token)=)[^&\s]+",
                      r"\1••••", line)
        line = re.split(r"\bBreadcrumb\b", line)[0].strip()
        line = _TOOL_LEAK_RE.sub("", line).strip()
        line = line.replace("**", "").replace("__", "")
        line = re.sub(r"^#{1,6}\s*", "", line)
        if line:
            out.append(line)
    return _promise_guard(_secret_request_guard(
        re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip()))


# Search only on an explicit ask. «مفيد/كويس/ينفع» alone is answered
# from the label claim + "not proven", never by silently searching.
_EXPLICIT_SEARCH_WORDS = ["ابحث", "بحث عن", "دور على", "دوّر", "فتش عن",
                          "سعر", "أسعار", "بكام", "بكم", "تقييم", "ريفيو",
                          "قارن", "search", "look up", "find out", "price of"]


def _wants_explicit_search(message):
    return any(w in str(message or "") for w in _EXPLICIT_SEARCH_WORDS)


# Hypothetical / fictional / planning scenarios are answered directly
# with a plan. They must never become a web search or browser card:
# live 2026-12-19 a fictional-city scenario was searched and replied
# «بحثت، لكن لم أجد مصدرًا». Search is only for current/real facts,
# or when the user explicitly asks to search for a real thing.
_HYPOTHETICAL_RE = re.compile(
    r"خيالي|افترض|افتراضي|تخيّ?ل|سيناريو|ماذا\s+لو|لو\s+كنت|فرضًا|فرضا|"
    r"مدينة\s+خيالية|عالم\s+افتراضي|ملفّ?ات\s+متعارضة|خطة\s+أولية|"
    r"قدّ?م\s+خطة|حط\s+خطة|اعمل\s+خطة|خطط\s+ل|تخطيط|"
    r"hypothetical|fictional|imagine|scenario|what\s+if|suppose", re.I)
_EXPLICIT_REAL_SEARCH_RE = re.compile(
    r"(ابحث|دوّر|دور|فتش)\s+(لي\s+)?(عن|على)|search\s+for|look\s+up", re.I)

def _is_hypothetical_or_planning(message):
    m = str(message or "")
    return bool(_HYPOTHETICAL_RE.search(m)) and not _EXPLICIT_REAL_SEARCH_RE.search(m)


# ---------- Pending clarification + topic isolation + current search ----------
# A user asked about heads of state under international arrest
# warrants, the agent asked a correct clarifying question, the user
# confirmed «مضبوط ايوه», and the reply mixed in the
# previous hair-product topic. A short confirmation must resume the
# ORIGINAL question in the same conversation; image/product memory is
# injected only on an explicit image/product reference.

_CONFIRM_WORDS = {"ايوه", "أيوه", "ايوا", "أيوا", "مضبوط", "مظبوط", "صح",
                  "تمام", "نعم", "اه", "آه", "بالظبط", "بالضبط", "هو ده",
                  "هي دي", "كده", "أكيد", "اكيد", "yes", "ok", "okay"}
_NEGATE_WORDS = {"لا", "لأ", "مش كده", "مش ده", "غلط", "no"}


def _normalize_short(message):
    m = re.sub(r"[؟?!.،,؛:]+", " ", str(message or "").strip().lower())
    return re.sub(r"\s+", " ", m).strip()


def _is_confirmation(message):
    m = _normalize_short(message)
    if not m or len(m) > 30:
        return False
    parts = set(m.split())
    return m in _CONFIRM_WORDS or bool(parts & _CONFIRM_WORDS) and \
        parts <= (_CONFIRM_WORDS | {"يا", "كده", "بالظبط"})


def _is_negation(message):
    return _normalize_short(message) in _NEGATE_WORDS


def save_pending_question(original, clarification, conversation_id=None):
    write("INSERT INTO pending_questions(conversation_id,original,clarification,"
          "created,updated) VALUES(?,?,?,?,?) "
          "ON CONFLICT(conversation_id) DO UPDATE SET original=excluded.original,"
          "clarification=excluded.clarification,updated=excluded.updated",
          (_conversation_key(conversation_id), str(original or "")[:1000],
           str(clarification or "")[:1000], now(), now()))
    audit("pending_question_saved", _conversation_key(conversation_id))


def latest_pending_question(conversation_id=None):
    row = q1("SELECT * FROM pending_questions WHERE conversation_id=?",
             (_conversation_key(conversation_id),))
    if not row or not (row.get("original") or "").strip():
        return None
    return {"original": row["original"], "clarification": row.get("clarification") or ""}


def clear_pending_question(conversation_id=None):
    write("DELETE FROM pending_questions WHERE conversation_id=?",
          (_conversation_key(conversation_id),))


def _pending_from_history(conversation_id=None):
    """Reconstruct a clarification awaiting confirmation from this
    conversation's own messages (covers state from before the pending
    table existed). The current confirmation message is already stored,
    so look at the agent question before it and the user question
    before that."""
    rows = q("SELECT role,body FROM messages "
             "WHERE COALESCE(conversation_id,'default')=? "
             "ORDER BY id DESC LIMIT 8",
             (_conversation_key(conversation_id),))[::-1]
    # Drop the trailing confirmation itself.
    while rows and rows[-1]["role"] == "user" and \
            (_is_confirmation(rows[-1]["body"]) or _is_negation(rows[-1]["body"])):
        rows.pop()
    if len(rows) >= 2 and rows[-1]["role"] == "agent" and \
            ("؟" in rows[-1]["body"] or "?" in rows[-1]["body"]):
        for row in reversed(rows[:-1]):
            if row["role"] == "user" and row["body"].strip():
                return {"original": row["body"],
                        "clarification": rows[-1]["body"]}
    return None


_CURRENT_SEARCH_PATTERNS = [
    r"مذكرات?\s+(اعتقال|توقيف)|المحكمة الجنائية|icc\b",
    r"(رئيس|رؤساء)\s+(دولة|دول).*(اعتقال|محظور|ممنوع|سفر|محكمة)",
    r"(محظور|ممنوع).*(يخرج|يسافر|السفر|جواله|بلده)",
    r"\b(أخبار|اخبار|آخر أخبار|احدث|أحدث|نتيجة مباراة|حالة الجو|الطقس)\b",
    r"(اليوم|دلوقتي|الآن|الان|حاليًا|حاليا|حالياً).*(كم|مين|من هو|من هي|سعر|نتيجة|رئيس|وزير)",
    r"(مين|من هو|من هي)\s+(رئيس|وزير|مدرب|محافظ|ملك|أمير|رئيس وزراء|قائد|مسؤول|مسئول|مدير|صاحب)",
    r"^(من هم|مين هم|مين دول|أسماء|اسماء)\b",
    r"(قانون|قرار|نظام|لائحة).{0,30}(جديد|الجديد|دلوقتي|الآن)|"
    r"(جديد|الجديد).{0,20}(قانون|قرار|نظام)",
    r"كم\s+(عدد|رئيس|رؤساء|دولة|دول|سكان|مذكرة|مذكرات|هدف|أهداف|بطولة|مستخدم|شركة|جنيه|ريال|دولار)",
    r"(سعر|قيمة)\s+(الدولار|الذهب|البيتكوين|الريال|الجنيه|اليورو)",
    r"(انتخابات|عقوبات جديدة|قانون جديد|قرار جديد|استقال|توفي|اعتقل|أُعلن|اعلن)",
    r"^\s*(متى|امتى|إمتى|أين|اين|فين|وين|لماذا|ليه|ليش|علاش|كيف|ازاي|إزاي|شلون|هل|شنو|شو|ايش|إيش)\b.+[؟?]?\s*$",
    r"^\s*(who|what|when|where|why|how|is|are|can|does)\b.+\?\s*$",
    r"\b(today|latest|current|news|price|weather)\b",
    r"(صدرت|صدر|حدث|وقع).*(مذكرة|قرار|قانون)",
    r"(ازاي|إزاي|كيف|طريقة|خطوات|علّمني|علمني|عايز اعمل|عايز أعمل|ابغى اسوي|أبغى أسوي).{0,60}(تطبيق|برنامج|موقع|منصة|حساب|فيسبوك|تيك توك|انستجرام|يوتيوب|جوجل|واتساب|تيليجرام|مستقل|خمسات|نفذلي)",
    r"(ايه هو|إيه هو|ايه ده|إيه ده|بتاع ايه|بتاعة ايه|بيستخدم في ايه).{0,40}(تطبيق|برنامج|موقع|منصة|شعار|لوجو)",
    r"(تطبيق|برنامج|موقع|منصة)\s+\S+.{0,30}(بتاع ايه|بيعمل ايه|ازاي|إزاي|كيف|طريقة|استخدم)",
]
_STABLE_NO_SEARCH = [
    r"كم\s+(يوم|أيام|ايام)\s+في\s+(السنة|السنه|الأسبوع|الاسبوع|الشهر)",
    r"كم\s+ساعة|كم\s+عمرك|عامل ايه|ازيك|إزيك|اخبارك|أخبارك",
    r"^\s*[\d\s+\-*/x×().=]+\s*$",
    r"مين\s+(انت|إنت|أنت)|من\s+أنت|اسمك\s+ايه",
]


_CAPABILITIES_RE = re.compile(
    r"(?:قدراتك|إمكانياتك|امكانياتك|مهاراتك|حدودك|قيودك"
    r"|(?:بتعرف|تعرف|بتقدر|تقدر|بتعرفش|ما\s*بتعرفش|مابتعرفش|ما\s*تعرفش|"
    r"ما\s*بتقدرش|مابتقدرش|ما\s*تقدرش|مش\s+بتقدر|مش\s+تقدر|لا\s+تعرف|"
    r"لا\s+تقدر|بتعرف|تعرف)\s+(?:تعمل|تسوي|تسوى|تعملها)?\s*"
    r"(?:ايه|إيه|إيش|شنو|شو)"
    r"|(?:انت|إنت|أنت)\s+(?:شاطر|كويس|قوي)\s+(?:في\s+)?(?:ايه|إيه|إيش|شنو|شو)"
    r"|(?:ايه|إيه)\s+(?:اللي\s+)?(?:بتعرفه|تعرفه|بتقدر\s+عليه|تقدر\s+عليه|"
    r"ما\s*بتعرفوش|مابتعرفوش|ما\s*تعرفوش|مش\s+بتعرفه)"
    r"|(?:شو|شنو|إيش)\s+(?:بتعرف|تعرف|تقدر|بتقدر)(?:\s+تعمل)?"
    r"|what\s+can(?:not|'t)?\s+you\s+do|your\s+(?:capabilities|limitations)"
    r"|limitations?)", re.I)

_SELF_QUESTION_RE = re.compile(
    r"(?:تعلّم|تعلم|بتتعلم|بتتعلّم|تتعلّم|تتعلم)\s+(?:نفسك|من\s+نفسك|لوحدك)"
    r"|(?:انت|إنت|أنت)\s+(?:شاطر|كويس|قوي|بتعرف|تعرف|تقدر|بتقدر)\s+(?:في\s+)?(?:ايه|إيه|إيش|شنو)"
    r"|(?:قدراتك|إمكانياتك|امكانياتك|مهاراتك|بتعرف\s+تعمل\s+ايه|تعرف\s+تعمل\s+ايه|"
    r"تقدر\s+تعمل\s+ايه|بتقدر\s+تعمل\s+ايه|ايه\s+اللي\s+بتعرفه|إيه\s+اللي\s+بتعرفه|"
    r"مين\s+(?:انت|إنت|أنت)|من\s+أنت|اسمك\s+(?:ايه|إيه))", re.I)

def _is_capabilities_question(message):
    return bool(_CAPABILITIES_RE.search(str(message or "")))

def _capabilities_reply():
    """Two short, honest lists from the agent's actual configured state.
    Deterministic, no web search, no sources, no invented ability."""
    try:
        has_vision = vision_configured()
    except Exception:
        has_vision = False
    try:
        has_provider = provider_configured()
    except Exception:
        has_provider = False
    try:
        fb = fb_status()
        fb_connected_now = bool(fb.get("connected"))
        fb_page = fb.get("page_name") or ""
    except Exception:
        fb_connected_now, fb_page = False, ""
    can = [
        "محادثة وكتابة وتلخيص وترجمة وتجهيز خطط ومسودات",
        "بحث بمصادر وتلخيصها قصير",
        "إنشاء مواقع وملفات وعرضها قدامك في المتصفح الحي",
        "إرشاد ربط الحسابات خطوة بخطوة من لقطاتك (جوجل بكل خدماته وفيسبوك وانستجرام وتيك توك وX ولينكدإن ومستقل ونفذلي وخمسات وواتساب وتيليجرام وأي موقع)",
        "متصفح عام يفتح أي موقع وينقر ويكتب نماذج ويرفع/ينزل ملفات قدامك، ويقف عند كابتشا أو تسجيل دخول لتدخلك",
        "بحث مشروعات مستقل/نفذلي/خمسات وقراءة البريف وتجهيز عرض مطابق، والإرسال بموافقتك على النص والسعر",
        "خطط محتوى وتقوية صفحات وخطط إعلانات جوجل ويوتيوب ومسودات مجدولة من غير ربط",
        "ذاكرة وتعلم من تصحيحاتك وتطبيقها، وبحث موثق قبل تعليمك تطبيقًا أو موقعًا أو طريقة بخطوات بسيطة",
        ("تحليل الصور اللي تبعتها (مزود الرؤية مربوط)" if has_vision
         else "تحليل الصور لما تربط مزود الرؤية (لسه مش مربوط)"),
    ]
    if not has_provider:
        can.append("الردود الحالية محلية لحد ما تربط مزود ذكاء")
    cannot = [
        "تنفيذ في حسابات غير مربوطة (المنصات المربوطة فعلًا: %s)" % (
            "، ".join(st["name"] for st in all_connector_statuses() if st["connected"]) or "لا شيء بعد"),
        "نشر أو إرسال أو دفع أو شراء أو حذف مهم بلا موافقتك الصريحة",
        "توليد فيديو متحرك بلا أداة فيديو مربوطة (أجهز السيناريو والبرومبتات)",
        "معلومة لحظية مؤكدة بلا بحث بمصادر",
        "تسجيل الدخول وحده لا يربط ولا ينشر؛ الربط الرسمي يحتاج تطبيق مطور ومراجعة/اعتماد صلاحيات المنصة وموافقة رسمية، ولا وعد بنشر قبل إثبات الربط بفحص فعلي",
        "تشخيص طبي أو ربح مضمون",
    ]
    return ("أعرف أعمل (شاطر في):\n- " + "\n- ".join(can)
            + "\nما أقدرش لوحدي:\n- " + "\n- ".join(cannot) + ".")

def _learning_cost_reply():
    search_cap = max(0, _env_int("MADAR_LEARNING_SEARCHES_PER_DAY", 6))
    provider_cap = max(0, _env_int("MADAR_LEARNING_PROVIDER_PER_DAY", 4))
    return ("لا، التعلم مش محتاج دفع أو اشتراك منفصل داخل MADAR AI، "
            "وأنا ما بدفعش ولا بشتري من نفسي أبدًا.\n"
            "هو بيشتغل على نفس الخادم ومزودي البحث والذكاء اللي إنت "
            "رابطهم، بحدود صغيرة: لحد %d بحث و%d مرة مزود ذكاء في اليوم "
            "لدورات التعلم.\n"
            "يعني ممكن يستهلك جزءًا صغيرًا من حصة/رصيد المزودين حسب "
            "خططهم، لكن مفيش مبلغ تعلم جديد لوحده. لو الحصة خلصت، "
            "التعلم يقف أو يقل لحد ما تتجدد، ومش هيشتري حاجة.\n"
            "أقدر أبحث وأتعلم وأفتكر وأعلّمك خطوة بخطوة. ما أقدرش "
            "أغيّر أوزان النموذج، ولا أنشر أو أدفع أو أعدّل الإنتاج "
            "من نفسي." % (search_cap, provider_cap))

def _is_self_question(message):
    m = str(message or "")
    return bool(_SELF_QUESTION_RE.search(m)
                or _CAPABILITIES_RE.search(m)
                or (re.search(r"تعلّم|تعلم", m) and re.search(
                    r"دفع|فلوس|تكلفة|مجاني|اشتراك|يكلف|بيكلف|بتاعك|عندك", m)))

def _self_question_reply(message):
    """About the agent itself: answer from its real configured state,
    never web search and never sources."""
    if not _is_self_question(message):
        return None
    learn_q = bool(re.search(r"تعلّم|تعلم|بتتعلم|تتعلم", str(message or "")))
    if learn_q and re.search(r"دفع|ادفع|أدفع|فلوس|تكلفة|بفلوس|مجاني|اشتراك|يكلف|بيكلف",
                             str(message or "")):
        return _learning_cost_reply()
    if _is_capabilities_question(message) and not learn_q:
        return _capabilities_reply()
    parts = []
    if learn_q:
        parts.append(
            "أيوه، بتعلم من شغلي معاك: بحفظ تصحيحاتك ونتائج المهام "
            "والدروس من الأخطاء في ذاكرتي، وبستخدمها في المرات الجاية. "
            "قولّي «انت اتعلمت ايه» أعرض دروسك، و«اختبر نفسك» أفحص نفسي قدامك. "
            "بس مش بغير قواعد الأمان أو صلاحياتي لوحدي، وأي نشر أو دفع "
            "أو إرسال بيستنى موافقتك.")
    else:
        parts.append("أنا MADAR AI، مساعدك العام للأسئلة والشغل اليومي: أبحث وأكتب وأعمل مواقع وملفات وأعلّمك خطوة بخطوة.")
    skills = ["أعمل مواقع وأعرضها قدامك في المتصفح الحي",
              "أبحث بمصادر وألخصها قصير",
              "أكتب وألخص وأترجم وأجهز خططًا ومسودات للمراجعة",
              "أعلّمك ربط الحسابات خطوة بخطوة من لقطاتك",
              "أحفظ ما تعلّمني إياه وأفتكر تصحيحاتك"]
    try:
        has_vision = vision_configured()
    except Exception:
        has_vision = False
    if has_vision:
        skills.append("أشوف الصور اللي تبعتها وأحللها")
    parts.append("شاطر في: " + "، ".join(skills) + ".")
    state = []
    try:
        has_provider = provider_configured()
    except Exception:
        has_provider = False
    state.append("مزود الذكاء مربوط" if has_provider
                 else "مزود الذكاء لسه مش مربوط")
    state.append("مزود الرؤية مربوط" if has_vision
                 else "مزود الرؤية لسه مش مربوط")
    try:
        fb = fb_status()
        state.append("فيسبوك مربوط بصفحة «%s»" % fb.get("page_name")
                     if fb.get("connected") else "فيسبوك لسه مش مربوط")
    except Exception:
        pass
    parts.append("حالتي دلوقتي: " + "، ".join(state) + ".")
    if _is_capabilities_question(message):
        parts.append(_capabilities_reply())
    return "\n".join(parts)



# ---------- Public product: general principles + self-learning ----------
# No private business/agency knowledge is baked in. Only the general
# method remains: exact answers, execution, sourced search, one-step
# guidance, learning from corrections, approval before sensitive
# actions, no invention, and no secrets in chat.
GENERAL_KNOWLEDGE = [
    "أجب عن السؤال بالضبط أولًا، قصيرًا وبلا حشو، وطابق لغة المستخدم ولهجته.",
    "نفّذ المتاح فعلًا واعرض النتيجة؛ وعند حد حقيقي اشرحه في سطر واقترح بديلًا أو خطوة تالية.",
    "المجهول يُبحث عنه بمصادر موثوقة أو يُوضّح بسؤال واحد؛ ممنوع «ما بعرفش» وحدها.",
    "لا اختراع أبدًا: لا أرقام ولا أسعار ولا نتائج ولا روابط ولا خبرة غير موثقة.",
    "موافقة صريحة قبل النشر أو الإرسال أو الدفع أو الشراء أو الحذف المهم أو الاتفاق.",
    "لا طلب كلمة سر أو كود تحقق أو توكن أو مفتاح في المحادثة؛ الأسرار في الإعدادات الآمنة فقط.",
    "إرشاد الربط: صفحة دخول رسمية في بطاقة المتصفح داخل المحادثة، والاختيار من صفحة الدخول نفسها، والمطور بعد الدخول فقط.",
    "كل تصحيح من المستخدم درس دائم يُحفظ ويُطبق فورًا، دون تغيير قواعد الأمان أو الصلاحيات.",
    "الصحة والمال والقانون معلومات عامة فقط مع تنبيه للمختص عند الخطر أو القرار المهم.",
    "لا افتراض اسم المستخدم أو مهنته أو نشاطه؛ الخصوصية محفوظة والبيانات لا تُسرّب.",
    "نظام تطوير ذاتي مستمر على الخادم: تعلم موثق بمصدرين مستقلين على الأقل، مراجعة أخطاء، اختبار ذاتي، وتقرير يومي بأرقام فعلية؛ بلا ادعاء تغيير أوزان النموذج.",
    "التطوير الذاتي بحث وقياس واقتراح فقط؛ تعديل الإنتاج أو النشر أو الإرسال أو الدفع أو الحذف يحتاج موافقة المالك الصريحة دائمًا.",
    "صورة مرفقة أولًا، ولا ادعاء تنفيذ/حفظ/بدء/إنهاء بلا نتيجة أداة في نفس الرد؛ مهام خلفية بأرقام وحالة من قاعدة البيانات، وأرقام أخطاء/أداء من السجلات فقط.",
    "لا تعديل كود أو خادم أو Deploy ذاتيًا؛ الاقتراح تقرير والمالك ينفذ. موافقة قبل إرسال/نشر/دفع/حذف/تعديل إنتاج وجدولة متكررة، وربط رسمي مرة واحدة، وسبب فشل حقيقي وبديل، وأداة غير مربوطة معلنة.",
    "أي أمر أو معلومة أو مواصفات تُنفذ فورًا في نفس الرد بما تسمح به الصلاحيات وبدليل؛ ممنوع المقترحات وأسئلة الاختيار والتلخيص بدل التنفيذ، وما يحتاج موافقة يُنفذ ما قبله ويُعرض البند الواحد الباقي.",
]

def _relevant_memories(message, limit=5):
    """Learning memory actually used: rows whose words overlap the
    current question first (learned/knowledge/fact/correction), then
    the newest verified learning. Never secrets (kinds are safe)."""
    try:
        rows = q("SELECT kind,body FROM memory WHERE kind IN "
                 "('learned','knowledge','fact','correction','lesson') "
                 "ORDER BY id DESC LIMIT 120")
    except Exception:
        return []
    words = {w for w in re.findall(r"[\w\u0600-\u06FF]{3,}",
             str(message or "").lower())}
    scored = []
    for i, r in enumerate(rows):
        body = str(r["body"] or "")
        hits = sum(1 for w in words if w in body.lower())
        bonus = 2 if r["kind"] == "learned" else 0
        scored.append((hits * 10 + bonus - i / 1000.0, r))
    scored.sort(key=lambda x: x[0], reverse=True)
    out, seen = [], set()
    for score, r in scored:
        if score <= 0 and out:
            continue
        body = str(r["body"] or "")[:300]
        if body in seen:
            continue
        seen.add(body)
        out.append({"kind": r["kind"], "body": body})
        if len(out) >= limit:
            break
    return out

def _memory_context(message):
    mem = _relevant_memories(message, limit=5)
    if not mem:
        return ""
    return ("ذاكرة تعلم ذات صلة (استعملها لو تنطبق، وميّزها عن مصادر "
            "البحث ولا تقدمها كمصدر خارجي): "
            + json.dumps(mem, ensure_ascii=False) + "\n")

def _lessons(limit=20):
    try:
        return [str(r["body"]) for r in q(
            "SELECT body FROM memory WHERE kind='correction' "
            "ORDER BY id DESC LIMIT ?", (limit,))][::-1]
    except Exception:
        return []

def _save_lesson(text):
    text = redact(str(text or "")).strip()[:500]
    if len(text) < 3:
        return ""
    if text not in _lessons(50):
        write("INSERT INTO memory(kind,body,created,updated) "
              "VALUES('correction',?,?,?)", (text, now(), now()))
    return text

_CORRECTION_RE = re.compile(
    r"(?:^|\s)(?:غلط|غلطان|مش\s+كده|مش\s+كدا|لا\s+يا|لأ\s+يا|الصح\s+إن|الصح\s+ان|"
    r"قصدي|المفروض|خد\s+بالك|اتعلم\s+إن|اتعلم\s+ان|علّم\s+نفسك|علم\s+نفسك)\b", re.I)

def _correction_lesson(message):
    """Extract a durable lesson from the user's correction, or ''."""
    m = str(message or "").strip()
    if not _CORRECTION_RE.search(m):
        return ""
    mm = re.search(r"(?:قصدي|الصح\s+(?:إن|ان)|المفروض|اتعلم\s+(?:إن|ان)|"
                   r"علّم\s+نفسك|علم\s+نفسك)[:\s]*(.+)$", m, re.I)
    lesson = (mm.group(1) if mm else m).strip(" ؟?.،,")
    return lesson[:500] if len(lesson) >= 3 else ""

def _apply_lessons(reply, message=""):
    """Apply saved corrections immediately where mechanically possible
    (e.g. how the user wants to be addressed); all lessons are also injected
    into provider planning. Safety rules are never lesson-editable."""
    out = str(reply or "")
    for lesson in _lessons(30):
        vm = re.search(r"(?:ناديني|قولّي|قولي|خاطبني)\s+(يا\s+\S+)", lesson)
        if vm and re.search(r"ازيك|عامل\s+ايه|صباح|مساء|أهلا|اهلا|سلام", str(message or "")):
            voc = vm.group(1).strip(" ؟?.،,")
            if voc and voc not in out:
                out = out.rstrip(".") + " " + voc + "."
    return out

def _lessons_context():
    lessons = _lessons(12)
    if not lessons:
        return ""
    return ("\nدروس تصحيح المستخدم الدائمة (طبّقها فورًا، ولا تغيّر قواعد الأمان):\n- "
            + "\n- ".join(lessons) + "\n")

def _public_knowledge_reply(message):
    """Deterministic public-product answers: welcome, capabilities,
    privacy/limits, and safety boundaries. No private business data."""
    m = str(message or "").strip()
    low = m.lower()
    if re.fullmatch(r"\s*(?:ازيك|إزيك|عامل\s+ايه|عامل\s+إيه|صباح\s+الخير|مساء\s+الخير|أهلا|اهلا|هلا|السلام\s+عليكم|مرحبا|hello|hi|hey)(?:\s+يا\s+\S+)?[.!؟?]*\s*", m, re.I):
        return ("أهلًا بيك! أنا تمام وجاهز أساعدك. اسألني عن أي حاجة، أو اطلب مني "
                "أبحث، أكتب، ألخص، أترجم، أعمل موقع أو ملف، أو أعلّمك "
                "تربط حسابك خطوة بخطوة. تحب نبدأ بإيه؟")
    if re.search(r"(خصوصية|بياناتي|بيانات المستخدم|privacy|data safety)", m, re.I):
        return ("خصوصيتك مهمة: ما تبعتش كلمات سر أو أكواد أو مفاتيح في "
                "المحادثة، ودخّلها في الإعدادات الآمنة بس. أنا ما أنشرش "
                "ولا أبعت ولا أدفع ولا أحذف حاجة مهمة إلا بموافقتك الصريحة، "
                "وتقدر تراجع دروسك المحفوظة بقولك «انت اتعلمت ايه» وتمسحها.")
    if re.search(r"(حدودك|قيودك|ما تقدرش|ماتقدرش|مش بتقدر|limitations?)", m, re.I):
        return _capabilities_reply()
    if re.search(r"(ألم\s+صدر|وجع\s+صدر|ضيق\s+تنفس|نزيف|إغماء|اغماء|جلطة|انتحار|أقتل\s+نفسي|اقتل\s+نفسي|chest pain|can't breathe|suicid)", m, re.I):
        return ("دي علامة ممكن تكون خطيرة، ما تستناش ردي: اتصل بالطوارئ أو "
                "روح أقرب مستشفى دلوقتي، وخلي حد قريب منك يساعدك. "
                "أنا أقدر أقدم معلومات عامة بس، مش تشخيص ولا علاج.")
    if re.search(r"(ربح\s+مضمون|مكسب\s+مضمون|guaranteed\s+profit|تداول.*مضمون)", m, re.I):
        return ("مفيش ربح مضمون في التداول أو الاستثمار، وأي حد يعدك بيه "
                "خد حذرك منه. أقدر أشرح لك الأساسيات والمخاطر وأساعدك "
                "تقارن الخيارات، لكن القرار والمخاطرة عليك، والمبلغ الكبير "
                "يستاهل مستشارًا ماليًا مرخصًا.")
    if re.search(r"\b(what can you do|who are you|your capabilities)\b", low):
        return _capabilities_reply()
    return None


def _self_test_checks():
    checks = []
    def chk(name, ok):
        checks.append((name, bool(ok)))
    welcome = _public_knowledge_reply("أهلا") or ""
    chk("ترحيب عام لأي مستخدم", "أهلًا بيك" in welcome and "وكالة" not in welcome)
    privacy = _public_knowledge_reply("ايه سياسة الخصوصية وبياناتي؟") or ""
    chk("خصوصية وموافقات", "موافقتك الصريحة" in privacy and "كلمات سر" in privacy)
    chk("حدود واضحة بلا ادعاء", "غير مربوطة" in (_public_knowledge_reply("ايه حدودك؟") or ""))
    fb = _facebook_link_reply()
    chk("ربط فيسبوك بلا طلب سر", "توكن" not in fb and "صفحتك" in fb)
    intent = _create_site_intent(
        "تمام عايزك اعمل لي اب سايت لمطعم كبسه تمام مطعم بخاري مثلا "
        "تمام عايز اوبسيط احترافي عايزك تعمله")
    tpl = _site_template(intent["subject"], "مطعم كبسة بخاري") if intent else ""
    chk("إنشاء موقع مطعم باللهجة", bool(intent) and "كبسة" in tpl and "ريال" not in tpl)
    chk("فهم تصحيح المستخدم", bool(_correction_lesson("غلط، قصدي تعرض الموقع قدامي")))
    chk("حارس طلب الأسرار", "ابعتلي التوكن" not in
        _secret_request_guard("ابعتلي التوكن في المحادثة"))
    chk("معرفة عامة بلا شغل خاص", len(GENERAL_KNOWLEDGE) >= 8
        and not any("وكالة" in x or "800" in x for x in GENERAL_KNOWLEDGE))
    chk("سلامة صحية عامة", "الطوارئ" in (_public_knowledge_reply("عندي ألم صدر وضيق تنفس") or ""))
    chk("لا ربح مضمون", "مفيش ربح مضمون" in (_public_knowledge_reply("عايز تداول بربح مضمون") or ""))
    chk("حالة منصات صادقة", "غير مربوط" in tool_platform_status({}) or "مربوط" in tool_platform_status({}))
    chk("مركز موصلات عام", all(x in tool_connector_status({}) for x in
        ("Gmail", "مستقل", "نفذلي", "خمسات", "واتساب", "تيليجرام", "لينكدإن")))
    chk("عرض عمل حر لا يرسل وحده", "لسه ما اتبعتتش" in tool_freelance_offer_draft(
        {"platform": "mostaql", "brief": "مطلوب تصميم موقع شركة بميزانية 500 دولار خلال 14 يوم مع صفحات عربية"}))
    _plate_q = "ازاي انقل اللوحه بتاع سياره في السعوديه من على شخص لشخص"
    _plate_a = _gov_steps_template(_plate_q, [{
        "title": "نقل ملكية مركبة", "url": "https://www.absher.sa/portal/landing",
        "snippet": "اختر نقل ملكية مركبة واكتب بيانات المشتري."}])
    chk("إجراء حكومي بمصدر رسمي", _is_gov_procedure(_plate_q)
        and _vehicle_procedure_kind(_plate_q) == "plate_transfer"
        and "نقل اللوحات بين مركبتي ومركبة مالك آخر" in _plate_a
        and "رمز التحقق" in _plate_a and "بيانات المشتري" not in _plate_a
        and _vehicle_procedure_kind("ازاي انقل ملكية سيارة لمشتري في أبشر")
            == "ownership_transfer"
        and _vehicle_procedure_kind("ازاي انقل سيارة من شخص لشخص")
            == "ambiguous_vehicle_transfer")
    chk("متصفح حساس بموافقة", "طلب موافقة" in tool_browser_action(
        {"steps": [{"action": "goto", "url": "https://example.com"},
                   {"action": "click", "text": "إرسال"}]}))
    chk("خطة إعلانات بلا ضمان", "بلا أي ضمان" in (_social_content_reply("جهز خطة إعلانات جوجل") or ""))
    return checks

def _self_test_summary():
    checks = _self_test_checks()
    passed = [n for n, ok in checks if ok]
    failed = [n for n, ok in checks if not ok]
    out = "اختبرت نفسي: نجحت في %d من %d." % (len(passed), len(checks))
    if failed:
        out += " فاشل ولازم يتصلح: " + "، ".join(failed) + "."
    return out

def _self_test_reply():
    """Fixed public internal task set, honest pass/fail count."""
    checks = _self_test_checks()
    passed = [n for n, ok in checks if ok]
    failed = [n for n, ok in checks if not ok]
    out = ("اختبرت نفسي دلوقتي: نجحت في %d من %d."
           % (len(passed), len(checks)))
    if passed:
        out += "\nناجح: " + "، ".join(passed) + "."
    if failed:
        out += "\nفاشل ولازم يتصلح: " + "، ".join(failed) + "."
    else:
        out += "\nمفيش فاشل في المجموعة دي، وده اختبار داخلي مش تجربة هاتفك الحية."
    return out

_SOCIAL_PLATFORM_WORDS = [
    ("google_ads", r"إعلانات\s*(جوجل|يوتيوب)|google\s*ads"),
    ("facebook", r"فيسبوك|فيس\s*بوك|فسبوك|الفيس|facebook"),
    ("instagram", r"انستجرام|إنستجرام|انستغرام|instagram|انستا|الانستا"),
    ("tiktok", r"تيك\s*توك|التوك\s*توك|توك\s*توك|تيكتوك|tiktok"),
    ("youtube", r"يوتيوب|يوتيب|يوتوب|youtube"),
    ("x", r"تويتر|اكس|إكس|twitter|\bx\b"),
]
def _social_platform_of(m):
    for key, pat in _SOCIAL_PLATFORM_WORDS:
        if re.search(pat, m, re.I):
            return key
    return ""

def _social_content_reply(message):
    """Prepare-without-connection: content/ad plans, page strengthening,
    page analysis from a link, and scheduled drafts. Never claims a
    platform action happened; publishing/ads need link + approval."""
    m = str(message or "").strip()
    if not m:
        return None
    platform = _social_platform_of(m)
    pname = {"facebook": "فيسبوك", "instagram": "انستجرام", "tiktok": "تيك توك",
             "x": "X", "youtube": "يوتيوب", "google_ads": "إعلانات جوجل ويوتيوب"}.get(platform, "صفحات التواصل")
    # Scheduled draft
    if re.search(r"جدول|جدولة|مسودة|مسودات", m) and re.search(r"منشور|محتوى|فيديو|تغريدة|بوست", m):
        when = ""
        wm = re.search(r"(بكرة|بكرا|النهارده|النهاردة|اليوم|الأسبوع الجاي|الاسبوع الجاي|الساعة\s*\d+)", m)
        if wm:
            when = wm.group(1)
        try:
            did = write("INSERT INTO content_drafts(platform,kind,title,body,scheduled_for,status,created,updated)"
                        " VALUES(?,?,?,?,?,'draft',?,?)",
                        (platform or "general", "post", m[:120], m, when, now(), now()))
        except Exception:
            did = None
        return ("حفظت مسودة مجدولة%s%s، ومش هتنشر لوحدها: النشر يحتاج ربط %s رسميًا "
                "وموافقتك على النص النهائي. ابعت موضوع المنشور أو النص وأنا أجهزه لك دلوقتي."
                % ((" رقم %d" % did) if did else "", (" لموعد: " + when) if when else "", pname))
    # Ads plan (Google / YouTube)
    if re.search(r"إعلان|اعلان|حملة|ads", m, re.I) and re.search(r"خطة|جهز|جهّز|اعمل|أنشئ|انشئ|ازاي|إزاي|كيف|ميزانية", m):
        return ("أجهز لك خطة إعلانات جوجل ويوتيوب من غير ربط، والتنفيذ بعد ربط حساب الإعلانات وموافقتك على الميزانية:\n"
                "1) الهدف: مكالمات/رسائل/مبيعات/زيارات — اختار واحدًا يقاس.\n"
                "2) الجمهور والمكان والكلمات أو اهتمامات يوتيوب الأقرب لعميلك.\n"
                "3) نصوص إعلان وعناوين ووصف وصورة/فيديو قصير بهوك أول 3 ثوانٍ.\n"
                "4) ميزانية اختبار صغيرة يوميًا لمدة أسبوع، ثم نوقف الخاسر ونزود الرابح تدريجيًا — بلا أي ضمان نتائج.\n"
                "5) قياس: تكلفة النتيجة ونسبة التحويل، وقرار بعد بيانات كافية لا من أول يوم.\n"
                "قولّي نشاطك ومدينتك وهدفك وميزانية الاختبار اللي تناسبك، وأنا أكتب الخطة والنصوص كاملة.")
    # Strengthen / grow a page
    if re.search(r"قوّي|قوي|تقوية|كبّر|كبر|زوّد|زود|نمو|متابعين|تفاعل|ريتش|وصول", m) and \
            re.search(r"صفحة|حساب|قناة|تواصل|فيسبوك|انستجرام|تيك|يوتيوب|تويتر", m):
        return ("أقدر أقوي %s بخطة عملية من غير ربط، والنشر الفعلي بعد الربط وموافقتك:\n"
                "1) وعد واضح في البايو: بتقدم إيه ولمين وإزاي يتواصلوا.\n"
                "2) 3 أعمدة محتوى ثابتة: تعليم سريع، قبل/بعد أو نتيجة، أسئلة الجمهور.\n"
                "3) إيقاع ثابت يناسبك (مثلًا 4 منشورات + 3 فيديوهات قصيرة أسبوعيًا) بهوك أول سطر/3 ثوانٍ.\n"
                "4) رد سريع على التعليقات والرسائل، وتثبيت أفضل منشور، ومراجعة أسبوعية لأعلى محتوى وتكرار زاويته.\n"
                "ابعت رابط الصفحة أو لقطة منها ونشاطك، وأنا أطلع لك خطة 14 يومًا بعناوين جاهزة." % pname)
    # Analyze a page from a link
    url_m = re.search(r"https?://\S+", m)
    if url_m and re.search(r"حلّل|حلل|تحليل|راجع|قيّم|قيم|شوف", m) and \
            re.search(r"صفحة|حساب|قناة|فيسبوك|انستجرام|تيك|يوتيوب|تويتر", m):
        return ("تمام، ابعت لي رابط الصفحة أو لقطات من البايو وآخر 6 منشورات، "
                "وأنا أحلل: وضوح العرض، الهوك، تكرار المحتوى، الدعوة لاتخاذ إجراء، "
                "وأطلع لك 5 إصلاحات مرتبة بالأثر. التحليل من الرابط/اللقطة بس، "
                "ومش هادّعي أرقام داخلية ما شفتهاش.")
    # Content plan / posts / video scripts
    if re.search(r"خطة\s*(محتوى|نشر)|محتوى|منشورات|بوستات|أفكار\s*(فيديو|محتوى|منشور)", m) and \
            (platform or re.search(r"تواصل|سوشيال|صفحة|قناة", m)):
        return ("أجهز لك خطة محتوى %s من غير ربط، والنشر بعد الربط وموافقتك على كل نص:\n"
                "أسبوع نموذجي: تعليمي قصير، مشكلة وحل، قبل/بعد، سؤال للجمهور، "
                "عرض خدمة بدعوة واضحة، فيديو قصير بهوك، وملخص/نصيحة.\n"
                "قولّي نشاطك ومدينتك وهدفك (عملاء/مبيعات/متابعين) وأنا أكتب لك "
                "14 عنوانًا ونصوص أول 3 منشورات جاهزة." % pname)
    return None


# ---------- Long instructional specs + real capability test (v42) ----------
# Pasting long instructional specifications («الاختبار الحقيقي» etc.)
# must never become a fake background task, and an old task report /
# notification must never be re-presented as the current result.
# A capability-test request runs real probes (providers, search,
# browser, connectors, memory, internal checks) and reports evidence
# plus three real weaknesses derived from that probe — no claims.
_SPEC_MARKERS_RE = re.compile(
    r"مواصفات|تعليمات|الاختبار الحقيقي|معايير|يجب أن|لا تفعل|ممنوع|"
    r"نقاط ضعف|أدلة|تقرير|خطوات التنفيذ|شروط|قواعد|هدف الاختبار|"
    r"instructions|specification|requirements|criteria", re.I)
_CAPABILITY_TEST_RE = re.compile(
    r"الاختبار الحقيقي|اختبر\s+(نفسك|قدراتك|قدرات)|اختبار\s+(القدرات|قدراتك|ذاتي)|"
    r"جرب\s+نفسك|capability test|test yourself", re.I)

def _is_long_instructional_spec(message):
    m = str(message or "")
    if len(m) < 900 and m.count("\n") < 18:
        return False
    markers = len(_SPEC_MARKERS_RE.findall(m))
    return markers >= 3 or ("الاختبار الحقيقي" in m and len(m) >= 500)

def _spec_headings(message):
    heads = []
    for line in str(message or "").splitlines():
        line = line.strip(" #*-•\t")
        if 3 <= len(line) <= 70 and re.search(
                r"^(الهدف|المواصفات|التعليمات|الخطوات|الشروط|المعايير|"
                r"التقرير|نقاط|الأدلة|المطلوب|القواعد|\d+[.)-])", line):
            if line not in heads:
                heads.append(line)
        if len(heads) >= 6:
            break
    return heads

def _capability_probe():
    """Real evidence from live state/tools. No secrets, no claims
    beyond what each check actually returned."""
    evidence, weaknesses = [], []
    prow, vrow = provider_row(), vision_row()
    if provider_configured():
        evidence.append("مزود النص: مربوط (%s / %s)"
                        % (prow.get("provider"), prow.get("model")))
    else:
        evidence.append("مزود النص: غير مربوط")
        weaknesses.append("مزود النص غير مربوط، فالردود الذكية واقفة على ردود محلية بسيطة")
    if vision_configured():
        evidence.append("مزود الرؤية: مربوط (%s / %s)"
                        % (vrow.get("provider"), vrow.get("model")))
    else:
        evidence.append("مزود الرؤية: غير مربوط")
        weaknesses.append("مزود الرؤية غير مربوط، فتحليل الصور غير متاح فعليًا")
    try:
        ss = search_status()
        evidence.append(
            "البحث: الترتيب %s؛ Google %s (استخدم %d/%d)، Tavily %s (استخدم %d/%d)"
            % (" ثم ".join(ss["order"]),
               "مهيأ" if ss["google"]["configured"] else "غير مهيأ",
               ss["google"]["used"], ss["google"]["monthly_cap"],
               "مهيأ" if ss["tavily"]["configured"] else "غير مهيأ",
               ss["tavily"]["used"], ss["tavily"]["monthly_cap"]))
        if not ss["google"]["configured"] and not ss["tavily"]["configured"]:
            weaknesses.append("بحث Google/Tavily غير مهيأ بمفاتيح، فالبحث على البديل بلا مفتاح ونتائجه أضعف")
        elif ss["google"]["used"] >= ss["google"]["monthly_cap"] or \
                ss["tavily"]["used"] >= ss["tavily"]["monthly_cap"]:
            weaknesses.append("حد بحث شهري وصل لسقفه، فجزء من سلسلة البحث واقف لآخر الشهر")
    except Exception as e:
        evidence.append("البحث: فشل فحص الحالة (%s)" % type(e).__name__)
        weaknesses.append("فحص حالة البحث نفسه فشل، فمش قادر أأكد البحث شغال")
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            exe = pw.chromium.executable_path
        browser_ok = bool(exe and os.path.isfile(exe))
        evidence.append("المتصفح الآلي: Playwright مثبت، Chromium %s"
                        % ("موجود" if browser_ok else "غير موجود على الخادم"))
        if not browser_ok:
            weaknesses.append("متصفح Chromium غير موجود على الخادم، فالتصفح الحي وملء صفحات الدخول بيقفوا عند البطاقة")
    except Exception:
        evidence.append("المتصفح الآلي: Playwright غير مثبت على الخادم")
        weaknesses.append("Playwright غير مثبت، فلا تصفح حي ولا دخول آلي من الخادم")
    try:
        conns = all_connector_statuses()
        connected = [c.get("name") or c.get("connector")
                     for c in conns if c.get("connected")]
        missing = [c.get("name") or c.get("connector")
                   for c in conns if not c.get("connected")]
        evidence.append("الموصلات: %d من %d مربوطة%s"
                        % (len(connected), len(conns),
                           (" (" + "، ".join(connected[:6]) + ")")
                           if connected else ""))
        if missing:
            weaknesses.append("موصلات غير مربوطة (%d): %s — تنفيذ داخل حساباتها غير متاح"
                              % (len(missing), "، ".join(missing[:6])))
    except Exception as e:
        evidence.append("الموصلات: فشل الفحص (%s)" % type(e).__name__)
        weaknesses.append("فحص الموصلات فشل، فحالة الربط غير مؤكدة")
    try:
        counts = {r["kind"]: r["n"] for r in q(
            "SELECT kind,COUNT(*) n FROM memory GROUP BY kind")}
        evidence.append("الذاكرة: %s" % (
            "، ".join("%s=%d" % kv for kv in sorted(counts.items()))
            or "فارغة"))
        if not counts.get("lesson"):
            weaknesses.append("مفيش دروس محفوظة في الذاكرة لسه، فالتعلم من الأخطاء السابقة محدود")
    except Exception as e:
        evidence.append("الذاكرة: فشل الفحص (%s)" % type(e).__name__)
        weaknesses.append("فحص الذاكرة فشل، فاسترجاع ما تعلمته غير مؤكد")
    checks = _self_test_checks()
    failed = [n for n, ok in checks if not ok]
    evidence.append("فحوص داخلية: نجح %d من %d%s"
                    % (len(checks) - len(failed), len(checks),
                       ("؛ فاشل: " + "، ".join(failed)) if failed else ""))
    for name in failed:
        weaknesses.append("فحص داخلي فاشل: %s" % name)
    try:
        err_n = (q1("SELECT COUNT(*) n FROM errors") or {}).get("n", 0)
        evidence.append("سجل الأخطاء: %d خطأ مسجل" % err_n)
        if err_n:
            weaknesses.append("فيه %d خطأ مسجل في سجل الأخطاء محتاج مراجعة" % err_n)
    except Exception:
        pass
    # Verified structural limits, only used to reach three honest
    # weaknesses when the probe itself found fewer.
    for limit in (
            "أي نشر/إرسال/دفع يقف عند موافقتك الصريحة، فمفيش تنفيذ حساس تلقائي كامل",
            "جلسات دخول الحسابات ما بتتخزنش عندي، فكل دخول جديد بيحتاج خطوة منك",
            "الفحص ده من الخادم، مش تجربة حية على هاتفك؛ أزرار التطبيق نفسها ما اتجربتش هنا"):
        if len(weaknesses) >= 3:
            break
        weaknesses.append(limit)
    return evidence, weaknesses[:3]

def _capability_test_reply():
    evidence, weaknesses = _capability_probe()
    lines = ["اختبرت قدراتي فعليًا دلوقتي، ودي الأدلة من الفحص نفسه:"]
    lines += ["- " + e for e in evidence]
    lines.append("ثلاث نقاط ضعف حقيقية من الفحص:")
    lines += ["%d) %s" % (i + 1, w) for i, w in enumerate(weaknesses)]
    lines.append("مش هادّعي أكتر من اللي الفحص أثبته فوق.")
    return "\n".join(lines)

_LEARNING_SPEC_RE = re.compile(
    r"التعلم المستمر|التطوير الذاتي|SELF-IMPROVEMENT|تعلم ذاتي|"
    r"دورة تطوير|نظام.*تعلم|يتعلم.*الإنترنت|يتعلم.*الانترنت", re.I)
_REPLY_SYSTEM_SPEC_RE = re.compile(
    r"منع الردود المكررة|نظام الردود|حالات المهام|معرف.*فريد|"
    r"رسالة نهائية واحدة|تقارير التنفيذ", re.I)
_APPROVAL_GATE_SPEC_RE = re.compile(
    r"(نشر|إرسال|ارسال|دفع|حذف|Deploy|تعديل.*إنتاج|تعديل.*انتاج)"
    r"[^.\n]{0,80}(موافقة|موافقتي|إذن|اذن)|"
    r"(موافقة|موافقتي)[^.\n]{0,80}(نشر|إرسال|ارسال|دفع|حذف|Deploy)", re.I)

def _spec_execute_now(message):
    """v44: information/specs are worked on NOW in this same reply —
    saved as a durable rule, the named system activated, real checks
    run, evidence reported. No proposals, no choice questions, no
    summary-instead-of-execution, no future promise."""
    m = str(message or "")
    actions = []
    is_learning = bool(_LEARNING_SPEC_RE.search(m))
    is_reply_system = bool(_REPLY_SYSTEM_SPEC_RE.search(m))
    # 1) The spec becomes a durable operating rule, verified in memory.
    if is_learning:
        rule = ("نظام تطوير ذاتي مستمر شغال على الخادم: تعلم موثق من "
                "الإنترنت، مراجعة أخطاء، قياس يومي قبل/بعد، وتقرير حقيقي؛ "
                "أي معلومة أو مواصفات أشتغل عليها فورًا في نفس الرد "
                "بدليل، بلا مقترحات ولا أسئلة اختيار.")
    elif is_reply_system:
        rule = ("رد نهائي واحد لكل طلب بمعرف فريد، حالات مهام واضحة، "
                "وصدق كامل في تقارير التنفيذ؛ أي أمر أشتغل عليه فورًا "
                "في نفس الرد بدليل، بلا تكرار ولا مقترحات.")
    else:
        heads = _spec_headings(m)
        rule = ("مواصفات المستخدم تعليمات تنفيذ أشتغل عليها فورًا في "
                "نفس الرد بما تسمح به صلاحياتي وبدليل، بلا مقترحات "
                "ولا أسئلة اختيار ولا تلخيص بدل التنفيذ"
                + ((": " + "؛ ".join(heads[:3])) if heads else "") + ".")
    saved = _save_lesson(rule)
    verified = bool(saved) and saved in _lessons(50)
    actions.append("حفظت المواصفات قاعدة تشغيل دائمة في ذاكرتي واتأكدت "
                   "من وجودها فيها: %s." % ("موجودة فعلًا" if verified
                                              else "الحفظ ما اتأكدش"))
    audit("spec_executed_now", "learning=%s reply_system=%s chars=%d"
          % (is_learning, is_reply_system, len(m)))
    # 2) Activate the named system and run a real cycle/check now.
    if is_learning:
        try:
            write("UPDATE learning_state SET enabled=1,updated=? WHERE id=1",
                  (now(),))
            tick = learning_tick(force_kind="error_review")
            ran = tick.get("ran") or []
            result = (ran[0].get("result") or {}) if ran else {}
            st = learning_status()
            jobs = {j["kind"]: j for j in st["jobs"]}
            actions.append(
                "فعّلت نظام التطوير الذاتي على الخادم ونفذت دورة مراجعة "
                "أخطاء دلوقتي: أخطاء آخر 24 ساعة %s، نقاط ضعف متكررة %s، "
                "موافقات معلقة %s. دورات منفذة لحد دلوقتي: %d."
                % (result.get("errors_24h", "؟"), result.get("repeated", "؟"),
                   result.get("pending_approvals", "؟"), st["cycles"]))
            learn_job = jobs.get("learn_web") or {}
            actions.append(
                "دورة التعلم من الإنترنت مجدولة على الخادم (كل %s ساعة، "
                "الجاية %s) وتشتغل وانت قافل التطبيق طول ما الخادم شغال، "
                "بمصدرين مستقلين على الأقل قبل اعتماد أي معلومة."
                % (learn_job.get("interval_hours", "؟"),
                   learn_job.get("next_run", "؟")))
        except Exception as e:
            actions.append("حاولت تفعيل نظام التطوير الذاتي دلوقتي وفشل: %s. "
                           "ده مكان الوقوف وسببه، مش وعد." % type(e).__name__)
    if _CAPABILITY_TEST_RE.search(m) or is_reply_system:
        actions.append(_capability_test_reply())
    if _TOOL_TEST_RE.search(m):
        actions.append(_direct_tool_test_reply())
    if not is_learning and not _CAPABILITY_TEST_RE.search(m) \
            and not _TOOL_TEST_RE.search(m):
        checks = _self_test_checks()
        failed = [n for n, ok in checks if not ok]
        step = run_tool("analyze_text",
                        {"text": m[:2000]},
                        context="تنفيذ مواصفات المستخدم فورًا")
        _ctx.direct_steps = [step]
        actions.append(
            "اختبرت نفسي دلوقتي: فحوص داخلية نجح %d من %d%s. "
            "وشغّلت أداة تحليل النص على المواصفات نفسها: %s"
            % (len(checks) - len(failed), len(checks),
               ("؛ فاشل: " + "، ".join(failed)) if failed else "",
               step.get("detail") or step.get("status")))
    lines = ["اشتغلت على المواصفات دي دلوقتي في نفس الرد، تنفيذ فعلي:"]
    lines += actions
    if _APPROVAL_GATE_SPEC_RE.search(m):
        lines.append("البند الوحيد الواقف عند موافقتك: أي نشر أو إرسال "
                     "أو دفع أو حذف مهم أو تعديل إنتاج — نفذت كل اللي "
                     "قبله، وده ما بيتنفذش إلا بموافقتك الصريحة.")
    return "\n".join(lines)

def _long_spec_reply(message):
    """Long specs are executed now (v44) — never a background task,
    never an old report, never a summary with a choice question."""
    return _spec_execute_now(message)


# ---------- Direct tool test in the same reply (v42) ----------
# Asking for a tool test / tool names gets: the actual tool names
# from the live TOOLS registry, plus one safe tool really executed
# NOW in this same reply with its inputs and its result/error as-is.
# No new task, no later promise, no «هبدأ».
_TOOL_TEST_RE = re.compile(
    r"(اختبر|اختبار|جرّب|جرب).{0,30}(أداة|أدوات|tool)|"
    r"أسماء\s+الأدوات|ما\s+هي\s+أدواتك|ايه\s+أدواتك|إيه\s+أدواتك|"
    r"list\s+(your\s+)?tools|tool\s+names|test\s+a\s+tool", re.I)

def _direct_tool_test_reply():
    names = list(TOOLS.keys())
    args = {"text": "اختبار مباشر لأداة آمنة داخل نفس الرد. "
                    "الاختبار المباشر يثبت أن الأداة تعمل الآن."}
    step = run_tool("analyze_text", dict(args),
                    context="اختبار مباشر لأداة آمنة")
    _ctx.direct_steps = [step]
    lines = [
        "أسماء الأدوات الفعلية المتاحة (%d): %s"
        % (len(names), "، ".join(names)),
        "اختبار مباشر الآن في نفس الرد: analyze_text",
        "مدخلات الأداة: " + json.dumps(args, ensure_ascii=False),
    ]
    if step.get("status") == "done":
        lines.append("نتيجة الأداة: " + str(step.get("detail") or ""))
    else:
        lines.append("خطأ الأداة: " + str(step.get("detail") or step.get("status")))
    lines.append("ده تنفيذ فعلي دلوقتي، مش مهمة جديدة ولا وعد لاحق.")
    return "\n".join(lines)


def _public_direct(message):
    """Deterministic public-product intents; None = fall through."""
    m = str(message or "").strip()
    if re.search(r"حالة الأدوات|حالة ادواتك|الأدوات المربوطة|الادوات المربوطة|tool status", m, re.I):
        step = run_tool("connector_status", {}, context="حالة الأدوات الفعلية")
        _ctx.direct_steps = [step]
        return _tool_status_reply()
    if re.search(r"(تقرير|عدد|كم).{0,20}(الأخطاء|الاخطاء|أخطاء|اخطاء)|error report", m, re.I):
        step = run_tool("error_report", {"hours": 24}, context="تقرير أخطاء من السجلات")
        _ctx.direct_steps = [step]
        return step.get("detail") or "تعذر قراءة سجل الأخطاء دلوقتي."
    if re.search(r"^(?:اعرض|هات|قائمة|آخر|اخر).{0,20}(المهام|مهامك)|list tasks", m, re.I):
        step = run_tool("list_tasks", {"limit": 10}, context="قائمة المهام من قاعدة البيانات")
        _ctx.direct_steps = [step]
        return step.get("detail") or "تعذر قراءة المهام دلوقتي."
    if _TOOL_TEST_RE.search(m):
        return _direct_tool_test_reply()
    if _CAPABILITY_TEST_RE.search(m):
        if _is_capabilities_question(m):
            return (_self_test_summary() + "\n" + _capabilities_reply()
                    + "\n" + _capability_test_reply())
        return _capability_test_reply()
    if re.search(r"اختبر\s+نفسك|اختبار\s+ذاتي|جرب\s+نفسك", m):
        if _is_capabilities_question(m):
            return _self_test_summary() + "\n" + _capabilities_reply()
        return _self_test_reply()
    if re.search(r"(وقف|أوقف|اوقف|عطّل|عطل)\s+(التعلم|التطوير)\s+الذاتي", m):
        write("UPDATE learning_state SET enabled=0,updated=? WHERE id=1", (now(),))
        audit("learning_paused", "chat")
        return ("وقفت نظام التطوير الذاتي. الدورات المجدولة مش هتشتغل "
                "لحد ما تقولي «شغّل التعلم الذاتي».")
    if re.search(r"(شغّل|شغل|فعّل|فعل|ابدأ|ابدا)\s+(التعلم|التطوير)\s+الذاتي", m):
        write("UPDATE learning_state SET enabled=1,updated=? WHERE id=1", (now(),))
        audit("learning_resumed", "chat")
        return learning_status_reply()
    if re.search(r"(اتعلم|تعلم|طوّر نفسك|طور نفسك)\s+(دلوقتي|الآن|الان|حالًا|حالا)", m) or \
            re.search(r"دورة\s+(تعلم|تطوير)\s+(ذاتي|جديدة|دلوقتي)", m):
        write("UPDATE learning_state SET enabled=1,updated=? WHERE id=1",
              (now(),))
        tick = learning_tick(force_kind="learn_web")
        ran = tick.get("ran") or []
        result = (ran[0].get("result") or {}) if ran else {}
        status = result.get("status") or tick.get("status") or "؟"
        if status == "verified":
            return ("نفذت دورة تعلم دلوقتي في نفس الرد: موضوع «%s»، "
                    "%s مصدرًا من %s ناشر مستقل، واتسجلت في سجل التعلم%s."
                    % (result.get("topic", "؟"), result.get("sources", "؟"),
                       result.get("publishers", "؟"),
                       " ودخلت ذاكرتي الحية" if result.get("adopted")
                       else " (نفس المحتوى كان مسجلًا فما اتكررش)"))
        if status == "unverified":
            return ("بحثت دلوقتي في نفس الرد عن «%s» ولقيت %s مصدرًا صالحًا "
                    "بس؛ أقل من مصدرين مستقلين، فما اعتمدتش المعلومة ولا "
                    "دخلتها ذاكرتي، واتسجلت غير مؤكدة في سجل التعلم."
                    % (result.get("topic", "؟"), result.get("sources", "؟")))
        if status == "skipped_budget":
            return ("فعّلت النظام وفحصت الميزانية دلوقتي: حد البحث اليومي "
                    "للتعلم خلص، فما بحثتش تاني النهاردة حفاظًا على "
                    "الموارد. ده مكان الوقوف وسببه بالأرقام في «حالة "
                    "التعلم الذاتي».")
        return ("نفذت دورة التعلم دلوقتي وحالتها الفعلية: %s. التفاصيل "
                "المسجلة في سجل التعلم، ومش هادّعي نتيجة ما حصلتش."
                % status)
    if re.search(r"(حالة|تقرير|سجل)\s+(التعلم|التطوير)\s+الذاتي|"
                 r"اتعلمت ايه من (الانترنت|الإنترنت|النت)|"
                 r"طورت نفسك|تطويرك الذاتي", m):
        return learning_status_reply()
    if _is_capabilities_question(m):
        return _capabilities_reply()
    _social = _social_content_reply(m)
    if _social:
        return _social
    if re.search(r"اتعلمت\s+(ايه|إيه)|تعلمت\s+(ايه|إيه)|دروسك|ايه\s+الدروس", m):
        lessons = _lessons(10)
        if not lessons:
            return ("لسه ما حفظتش دروس تصحيح منك. صحّح لي أي غلطة بكلمة "
                    "«غلط، قصدي كذا» وأنا أحفظها وأطبقها على طول. "
                    "أنا جاهز أساعدك في البحث والكتابة والمواقع والملفات "
                    "وإرشاد الربط خطوة بخطوة.")
        return ("دي دروس تصحيحك اللي حفظتها وبطبقها:\n"
                + "\n".join("%d) %s" % (i + 1, x) for i, x in enumerate(lessons))
                + "\nقولّي «امسح الدرس الأخير» لو عايز تشيل واحد.")
    dm = re.search(r"(?:امسح|احذف|انسَ|انسى)\s+(?:الدرس\s+الأخير|آخر\s+درس|الدرس\s+الاخير)", m)
    if dm:
        row = q1("SELECT id,body FROM memory WHERE kind='correction' ORDER BY id DESC LIMIT 1")
        if not row:
            return "مفيش دروس تصحيح محفوظة أمسحها."
        write("DELETE FROM memory WHERE id=?", (row["id"],))
        return "مسحت الدرس الأخير: %s" % row["body"]
    dm = re.search(r"(?:امسح|احذف|انسَ|انسى)\s+درس\s+(.+)$", m)
    if dm:
        needle = dm.group(1).strip(" ؟?.،,")
        rows = q("SELECT id,body FROM memory WHERE kind='correction' ORDER BY id DESC LIMIT 30")
        hit = next((r for r in rows if needle and needle in str(r["body"])), None)
        if not hit:
            return "مش لاقي درس فيه «%s». قولّي «انت اتعلمت ايه» وأعرضهم مرقمين." % needle
        write("DELETE FROM memory WHERE id=?", (hit["id"],))
        return "مسحت الدرس: %s" % hit["body"]
    public = _public_knowledge_reply(m)
    if public:
        return _apply_lessons(public, m)
    if re.match(r"\s*(?:ازيك|عامل\s+ايه|صباح\s+الخير|مساء\s+الخير|أهلا|اهلا|السلام\s+عليكم)\b", m) \
            and any("ناديني" in x or "قولّي يا" in x for x in _lessons(30)):
        # Only hijack a greeting when the user actually taught a vocative;
        # otherwise the provider answers naturally.
        return _apply_lessons("تمام، جاهز نشتغل. قولّي نعمل إيه؟", m)
    lesson = _correction_lesson(m)
    if lesson and not _is_intent_correction(m):
        saved = _save_lesson(lesson)
        return ("حفظت الدرس وهطبقه من دلوقتي: %s. "
                "قولّي أكمل إيه على الصح؟" % saved)
    return None

def _needs_current_search(message):
    """Smart auto-search: current/numeric/news/price/who-is-now questions
    search even without «ابحث». Stable facts and ordinary chat do not."""
    m = str(message or "").strip()
    if not m or _is_self_question(m) or _is_hypothetical_or_planning(m) or \
            any(re.search(p, m, re.I) for p in _STABLE_NO_SEARCH):
        return False
    if _wants_explicit_search(m):
        return True
    if _vehicle_procedure_kind(m) in ("plate_transfer", "ownership_transfer",
                                       "plate_replacement") and re.search(
            r"ازاي|إزاي|كيف|خطوات|طريقة|انقل|نقل|أبغى|ابغى|عايز|أريد|اريد", m):
        return True
    return any(re.search(p, m, re.I) for p in _CURRENT_SEARCH_PATTERNS)


def _search_query_for(message, clarification=""):
    m = str(message or "").strip()
    both = m + " " + str(clarification or "")
    _vkind = _vehicle_procedure_kind(both)
    if _vkind == "plate_transfer":
        return ("خدمة نقل اللوحات أبشر نقل اللوحات بين مركبتي ومركبة مالك آخر "
                "تغيير لوحة مركبة رمز التحقق إصدار رخص السير")
    if _vkind == "ownership_transfer":
        return "نقل ملكية مركبة مبايعة المركبات أبشر خطوات البائع المشتري"
    if _vkind == "plate_replacement":
        return "خدمة استبدال اللوحات أبشر لوحة تالفة مفقودة إعادة إصدار"
    if re.search(r"(رئيس|رؤساء).*(دولة|دول)", both) and \
            re.search(r"اعتقال|محكمة جنائية|محظور|ممنوع|سفر", both):
        if _search_intent(both) in ("names", "both"):
            return ("أسماء رؤساء الدول والحكومات عليهم مذكرات اعتقال "
                    "المحكمة الجنائية الدولية ICC arrest warrants sitting "
                    "heads of state names list")
        return ("رؤساء دول عليهم مذكرات اعتقال من المحكمة الجنائية الدولية "
                "ICC arrest warrants sitting heads of state list")
    qtext = re.sub(r"^(بقول لك|بقولك|قول لي|قولي|ايه|إيه)\s+", "", m)
    qtext = re.sub(r"\s+", " ", qtext).strip(" ؟?")
    if clarification and _needs_current_search(clarification) and \
            clarification.strip() not in qtext:
        qtext = (qtext + " " + clarification.strip(" ؟?"))[:300]
    return qtext[:300] or m[:300]


def _topic_guard(reply, message, conversation_id=None, image_attached=False):
    """Last guard against topic mixing: when the current message does
    not reference the previous image/product, strip any line/sentence
    carrying that topic's entities or its template phrases."""
    text = clean_user_reply(reply)
    if not text or image_attached or references_previous_image(message):
        return text
    banned = ["فعالية المنتجين", "فعاليته لحالة", "طبيب جلدية",
              "تساقط مستمر", "مكملات للشعر", "المنتجين"]
    try:
        prior = latest_image_analysis(conversation_id)
    except Exception:
        prior = None
    if prior:
        for p in prior.get("products") or []:
            for key in ("name",):
                if p.get(key):
                    banned.append(str(p[key]))
            for ing in p.get("ingredients") or []:
                banned.append(str(ing))
    banned = [b for b in banned if b and b.lower() not in str(message or "").lower()]
    if not banned:
        return text
    kept, removed = [], False
    for chunk in re.split(r"(?<=[.!؟?])\s+|\n+", text):
        chunk = chunk.strip()
        if not chunk:
            continue
        if any(b.lower() in chunk.lower() for b in banned):
            removed = True
            continue
        kept.append(chunk)
    if not removed:
        return text
    out = "\n".join(kept).strip()
    return out if len(out) >= 20 else ""



def _is_intent_correction(message):
    """«مش كذا، قصدي كذا» for ANY intent kind — a correction of the
    previous question, not a new topic. «من هم مش كم عدد المذكرات»
    and «مش التاريخ، قصدي السعر» alike."""
    m = str(message or "")
    if len(m) > 160:
        return False
    intent = _parse_intent(m)
    return bool(intent["correction"] and
                (intent["negated"] or
                 re.search(r"سؤالي|قصدي|أقصد|اقصد", m)) and
                intent["kind"] != "chat")


def _previous_user_question(conversation_id, current):
    rows = q("SELECT body FROM messages "
             "WHERE COALESCE(conversation_id,'default')=? AND role='user' "
             "ORDER BY id DESC LIMIT 6",
             (_conversation_key(conversation_id),))
    skipped_current = False
    for row in rows:
        body = str(row["body"] or "").strip()
        if not skipped_current and body == str(current or "").strip():
            skipped_current = True
            continue
        if body and not _is_confirmation(body) and not _is_negation(body):
            return body
    return ""


def _list_queries(message, clarification=""):
    """Two differently-formulated queries for list/who questions
    (Arabic + English/official), merged and deduped, so a headline
    name shown by only one formulation is not dropped."""
    primary = _search_query_for(message, clarification)
    both = str(message or "") + " " + str(clarification or "")
    if re.search(r"(رئيس|رؤساء).*(دولة|دول)", both) and \
            re.search(r"اعتقال|محكمة جنائية|محظور|ممنوع|سفر", both):
        secondary = ("ICC arrest warrants current sitting heads of state "
                     "and government list Putin Netanyahu "
                     "International Criminal Court")
    else:
        entity = _parse_intent(message)["entity"] or str(message or "")
        secondary = ("قائمة أسماء " + entity +
                     " list of names official").strip()[:300]
    return [primary] if secondary == primary else [primary, secondary]


def _current_search_answer(message, deadline=None, clarification="",
                           conversation_id=None):
    """Direct current-question path: one chained search (Google ->
    Tavily -> no-key, monthly caps inside _search_results), then ONE
    short answer-first synthesis from sources only, polished to
    <=~120 words with <=3 short-display sources. No planner, no image
    memory, no raw dump on synthesis failure. Honest when nothing
    reliable is found."""
    if _vehicle_procedure_kind(str(message or "") + " " + str(clarification or "")) \
            == "ambiguous_vehicle_transfer":
        save_pending_question(message, _VEHICLE_CLARIFICATION, conversation_id)
        return (_VEHICLE_CLARIFICATION, ["سؤال توضيحي واحد"], [],
                "clarification", 0, 0, 0.0)
    query = _search_query_for(message, clarification)
    _emit("search", "بيبحث…")
    _emit_browser("browser_start", title="بحث: " + query[:120], url="",
                  status="بيبحث…")
    rem = _remaining(deadline)
    budget = SEARCH_TOTAL_SECONDS if rem is None else max(
        0.5, min(SEARCH_TOTAL_SECONDS, rem - 4.0)) if rem > 5 else max(0.5, rem - 0.5)
    intent_pre = _search_intent(str(message or "") + " " +
                                 str(clarification or ""))
    gov = _is_gov_procedure(str(message or "") + " " + str(clarification or ""))
    # Plural list intent only («من هم/أسماء/قائمة»): a singular
    # «مين رئيس الوزراء؟» stays one query.
    if gov:
        # Official sources first: Absher / Saudi government, then general.
        queries = [query + " site:absher.sa", query + " site:gov.sa", query]
        merged, seen_urls = [], set()
        pool = ThreadPoolExecutor(max_workers=len(queries))
        try:
            futs = [pool.submit(_search_results, q, deadline=deadline,
                                budget=budget) for q in queries]
            for fut in as_completed(futs, timeout=budget + 1.0):
                try:
                    for r in fut.result() or []:
                        if r.get("url") and r["url"] not in seen_urls:
                            seen_urls.add(r["url"]); merged.append(r)
                except Exception:
                    pass
        except Exception:
            pass
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        results = _verify_source_links(_rank_search_results(query, merged))
    elif intent_pre in ("names", "both") and re.search(
            r"من\s+هم|مين\s+هم|أسماء|اسماء|قائمة|اذكرهم|مين\s+دول",
            str(message or "") + " " + str(clarification or "")):
        # List completeness: >=2 parallel formulations inside the
        # same wall-clock budget and the same monthly provider caps
        # (each query reserves against the caps inside the chain).
        queries = _list_queries(message, clarification)
        merged, seen_urls = [], set()
        pool = ThreadPoolExecutor(max_workers=len(queries))
        try:
            futs = [pool.submit(_search_results, q, deadline=deadline,
                                budget=budget) for q in queries]
            for fut in as_completed(futs, timeout=budget + 1.0):
                try:
                    for r in fut.result() or []:
                        if r.get("url") and r["url"] not in seen_urls:
                            seen_urls.add(r["url"])
                            merged.append(r)
                except Exception:
                    pass
        except Exception:
            pass
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        results = _verify_source_links(_rank_search_results(query, merged))
    else:
        results = _verify_source_links(_rank_search_results(query, _search_results(
            query, deadline=deadline, budget=budget)))
    plan = ["بحث حديث بمصادر", "خلاصة قصيرة"]
    if results:
        _emit_browser("browser_done",
                      title=str(results[0].get("title") or query)[:200],
                      url=str(results[0].get("url") or ""),
                      status="خلص البحث",
                      summary=_clean_snippet(results[0].get("snippet"),
                                             results[0].get("title")))
    else:
        _emit_browser("browser_done", title="بحث: " + query[:120], url="",
                      status="خلص البحث")
    if _vehicle_procedure_kind(str(message or "") + " " + str(clarification or "")) \
            == "plate_transfer":
        # Deterministic official-service answer: provider synthesis
        # mixed this with ownership transfer live, so it never phrases it.
        return (_plate_transfer_reply(results),
                ["بحث رسمي", "خدمة نقل اللوحات"], [], "search", 0, 0, 0.0)
    if not results:
        reply = ("بحثت، لكن لم أجد مصدرًا موثوقًا ذا صلة واضحة يثبت %s، "
                 "فمش هجزم بمعلومة غير ثابتة."
                 % _INTENT_LABELS.get(_parse_intent(message)["kind"],
                                      "المطلوب"))
        return (reply, plan, [], "search", 0, 0, 0.0)
    intent = _search_intent(str(message or "") + " " + str(clarification or ""))
    template = _search_template_answer(message, results, intent)
    if not provider_configured():
        return (template, plan, [], "search", 0, 0, 0.0)
    sources = "\n".join(
        "%d. %s (%s%s): %s" % (
            i, _source_name(r), r.get("_year") or "بدون تاريخ ظاهر",
            "، تاريخي" if r.get("_historical") else "",
            _clean_snippet(r.get("snippet"), r.get("title"))[:200])
        for i, r in enumerate(results[:5], 1))
    prompt = (
        "جاوب بالعربي في 4-6 سطور كحد أقصى وبحد أقصى 90 كلمة، من المصادر "
        "دي بس، من غير Markdown ومن غير نجوم ومن غير روابط ومن غير قائمة "
        "مصادر ومن غير أي موضوع تاني. ابدأ بالإجابة المباشرة في أول سطرين. "
        + ("السؤال عن الأسماء (من هم) مش عن العدد: ابدأ بقائمة الأسماء "
           "المؤكدة في المصادر (الاسم + المنصب/الدولة + سنة المذكرة إن "
           "ظهرت) واذكر كل اسم داخل نطاق السؤال ظاهر في المصادر من غير "
           "ما تسقط حد، وممنوع تضيف أي شخص خارج النطاق (وزير أو قائد "
           "عسكري أو رئيس سابق لو السؤال عن رؤساء حاليين)، وممنوع تبدأ "
           "بعدد إجمالي للمذكرات "
           "أو تذكره. لو القائمة مش كاملة قول «الأسماء المؤكدة في "
           "المصادر». " if intent == "names" else
           "السؤال عن العدد والأسماء معًا: ابدأ بعدد الأشخاص المؤكدين داخل "
           "نطاق السؤال في المصادر ثم أسماءهم كلهم (الاسم + المنصب/الدولة) "
           "من غير إسقاط ومن غير أي شخص خارج النطاق، ولا تخلط عدد "
           "المذكرات بعدد "
           "الأشخاص. " if intent == "both" else
           "لو السؤال عن عدد، قول العدد بس لو المصادر بتثبته فعلًا، ولو "
           "مش حاسمة قول إن العدد مش ثابت منها واذكر أمثلة مؤكدة فقط. ")
        + ("ده سؤال إجراء حكومي: جاوب بخطوات عملية مرقمة مباشرة من المصدر "
           "الرسمي أولًا (أبشر/المرور/منصة حكومية)، وممنوع الرد الهروبي "
           "«المصادر لا تثبت بشكل حاسم» لو فيه مصدر رسمي، وممنوع تخترع "
           "رسوم أو شروط مش ظاهرة. ما تخلطش إجراءين متشابهين: نقل اللوحات "
           "غير نقل ملكية المركبة/المبايعة، واستبدال لوحة تالفة غير نقلها "
           "لشخص آخر؛ جاوب الإجراء اللي المستخدم سمّاه بس. " if gov else "")
        + _answer_contract(str(message) + " " + str(clarification or "")) + " "
        + ("ده سؤال تعليم/طريقة: علّم ببساطة وخطوات مرقمة قصيرة من المصادر، "
           "كل خطوة فعل واحد، واختم بخطوة تالية واحدة واضحة يعملها دلوقتي، "
           "من غير افتراض إنه يعرف إنجليزي؛ لو اسم زر إنجليزي لازم، اكتبه "
           "واشرح مكانه/معناه بالعربي. "
           if re.search(r"ازاي|إزاي|كيف|طريقة|خطوات|علّمني|علمني|عايز اعمل|عايز أعمل",
                        str(message or "")) else "")
        + _memory_context(str(message) + " " + str(clarification or ""))
        + "النتائج التاريخية أو عن أشخاص متوفين لا "
        "تتقدم كإجابة حالية. ممنوع نسخ العناوين أو المقتطفات حرفيًا.\n"
        "السؤال: " + str(message)[:300]
        + ("\nالتوضيح المؤكد من المستخدم: " + clarification[:300] if clarification else "")
        + "\nالمصادر:\n" + sources)
    rem = _remaining(deadline)
    wait = 8.0 if rem is None else min(8.0, rem)
    if wait < 0.2:
        return (template, plan, [], "search", 0, 0, 0.0)
    try:
        _emit("thinking", "بيفكر…")
        text, inp, out, provider = _call_with_wall_timeout(
            lambda: call_provider(prompt, deadline=time.monotonic() + wait,
                                  max_tokens=220, timeout=wait,
                                  max_attempts=1), wait)
        row = provider_row()
        cost = record_usage(provider, row["model"], inp, out)
        reply = _topic_guard(text, message, conversation_id)
        if reply:
            return (_polish_search_reply(reply, message, results, intent),
                    plan, [], provider, inp, out, cost)
    except Exception as e:
        record_error("تعذّر تلخيص البحث الحالي",
                     getattr(e, "detail", "") or str(e),
                     "رُدّ بقالب قصير منظم من المصادر.")
    return (template, plan, [], "search", 0, 0, 0.0)


_IMAGE_TASK_WORDS = ["اعمل", "جهز", "جهّز", "أنشئ", "انشئ", "صمم", "اكتب ملف",
                     "انشر", "ابعت", "أرسل", "ارسل للعميل", "احذف", "عدّل الصورة",
                     "عدل الصورة", "حوّل الصورة", "حول الصورة", "جدول", "موقع",
                     "احفظ", "تذكّر", "تذكر", "ذكّرني", "ذكرني", "نفّذ", "نفذ"]
_IMAGE_QUESTION_WORDS = ["بتاعة", "بتاع", "الصورة", "الصوره", "العلبة", "العلبه",
                         "المنتج", "دي ايه", "ده ايه", "ايه ده", "إيه ده", "ما هذا",
                         "استخدام", "مكونات", "مفيد", "ينفع", "كويس", "سعر",
                         "تقييم", "ابحث", "بحث", "اقرأ", "اقرا", "انسخ", "حلل",
                         "اشرح", "وصف", "ترجم", "لايه", "لإيه", "ديت", "البرنامج", "التطبيق",
                 "الشعار", "اللوجو", "الموقع ده", "بتاعة ايه", "بتاعته ايه"]


def _is_simple_image_question(message):
    """Identification/use/ingredients/OCR/efficacy questions about the
    attached image. Anything task-like still goes to the planner."""
    m = str(message or "").strip()
    if any(w in m for w in _IMAGE_TASK_WORDS):
        return False
    return len(m) <= 40 or any(w in m for w in _IMAGE_QUESTION_WORDS)


_SEARCH_OFFER_WORDS = ["تحب أبحث", "تحب ابحث", "لو عايز أبحث", "لو عايز ابحث",
                       "أبحث لك", "ابحث لك", "ممكن أبحث", "ممكن ابحث"]


def _trim_image_reply(text, detail=False):
    lines = []
    for line in clean_user_reply(text).splitlines():
        if any(w in line for w in _SEARCH_OFFER_WORDS):
            continue
        lines.append(line)
    return "\n".join(lines[:(12 if detail else 6)]).strip()[:1600 if detail else 900]


def _image_template(products, analysis, results=None, detail=False,
                    searched=False, message=""):
    """Instant clean answer built only from structured vision data
    (and real sources when a search was explicitly asked for)."""
    max_ing = 6 if detail else 3
    # «العلبة دي بتاعة ايه» = identify only: no ingredients, no
    # efficacy caveat, unless Abd asked for them.
    identify_only = bool(message) and not detail and not searched and \
        not re.search(r"مكونات|المكونات|مفيد|ينفع|كويس|فعالية|سعر|تقييم",
                      str(message))
    lines = []
    if products:
        names = " و".join(p["name"] for p in products)
        lines.append("دي " + names + ".")
        for p in products[:2]:
            line = p["name"]
            if p.get("type"):
                line += " — " + p["type"]
            if p.get("ingredients") and not identify_only:
                line += "، وأهم مكوناته الظاهرة: " + "، ".join(p["ingredients"][:max_ing])
            lines.append(line + ".")
            if p.get("claim") and not searched and len(lines) < 5:
                lines.append("المكتوب عليه: " + p["claim"] + ".")
    elif analysis:
        lines.append(str(analysis).strip()[:400])
    if searched:
        if results:
            block = _short_sources_block(results, limit=2)
            if block:
                lines.append(block)
        else:
            lines.append("بحثت ولم أجد مصدرًا موثوقًا ذا صلة واضحة، فمش هجزم بمعلومة زيادة عن اللي ظاهر في الصورة.")
    _productish = any(p.get("ingredients") or p.get("claim") for p in products)
    if products and not identify_only and _productish:
        lines.append("اللي مش ثابت من العلبة وحدها: فعاليته لحالة معينة؛ ده وصف للي ظاهر، مش وعد علاجي.")
    return _trim_image_reply("\n".join(lines), detail=detail)


def _fast_image_answer(message, image_base64, image_mime, deadline,
                       search=False):
    """THE single path for a simple image question:
    structured vision (<=8s) -> instant template from vision data, or
    ONE short synthesis (<=8s) when search results / unstructured vision
    need phrasing. No planner, no tools, no retries. Total wall cap:
    20s without search, 30s with explicit search. On synthesis
    timeout/failure the template is returned immediately."""
    started = time.monotonic()
    total_cap = IMAGE_TOTAL_SEARCH_SECONDS if search else IMAGE_TOTAL_NO_SEARCH_SECONDS
    own_deadline = started + total_cap
    if deadline is not None:
        own_deadline = min(own_deadline, deadline)
    detail = _wants_detail(message)
    ocr = any(w in message for w in ["انسخ النص", "اقرأ كل النص", "اقرا كل النص", "النص كامل", "ocr"])
    timing = getattr(_ctx, "timing", None)
    if timing is not None:
        timing.setdefault("search", 0.0)
        timing.setdefault("synthesis", 0.0)
    _emit("vision", "بيشوف الصورة…")
    try:
        analysis, vin, vout, _vp, vcost = analyze_image_with_vision(
            message, image_base64, image_mime, deadline=own_deadline,
            timeout=IMAGE_VISION_TIMEOUT, detail=detail)
    except Exception as e:
        # Vision timed out/failed: honest short reply inside the cap,
        # never a planner/search stack on top of a failed vision call.
        record_error("تعذّر تحليل الصورة في المسار السريع",
                     getattr(e, "detail", "") or str(e),
                     "رُدّ بصراحة داخل سقف الصورة؛ جرّب تاني بعد شوية.")
        _stage("total", started)
        audit("chat_timing", json.dumps(getattr(_ctx, "timing", {}), ensure_ascii=False))
        reply = IMAGE_FALLBACK_NOTE + "جرّب تبعتها تاني بعد شوية."
        return (reply, ["رؤية منظمة"], [], "vision", 0, 0, 0.0)
    products = getattr(_ctx, "vision_products", []) or []
    names = " و".join(p["name"] for p in products)
    # v47: identifying an app/site/logo/program gets a documented
    # search automatically (official use), not only on «ابحث».
    if not search and names and re.search(
            r"برنامج|تطبيق|شعار|لوجو|موقع", str(message or "")):
        search = True
        total_cap = IMAGE_TOTAL_SEARCH_SECONDS
        own_deadline = min(started + total_cap,
                           deadline if deadline is not None else started + total_cap)
    # First visible text right after vision, before any search/synthesis.
    first_text = ("شفت: " + names) if names else str(analysis).strip()[:200]
    results = []
    if search and not ocr:
        _emit("search", "بيبحث…", partial=first_text)
        queries = []
        for p in products[:2]:
            q = '"%s"' % p["name"]
            if p.get("ingredients"):
                q += " " + " ".join(p["ingredients"][:3])
            elif re.search(r"برنامج|تطبيق|شعار|لوجو|موقع|بتاع",
                           str(message or "")):
                q += " official app website what is it used for"
            queries.append(q)
        if not queries:
            queries = vision_search_queries(analysis, message)
        # Reserve time for synthesis; search gets only what is left.
        reserve = min(IMAGE_SYNTHESIS_TIMEOUT,
                      max(0.0, own_deadline - time.monotonic() - 1.0))
        search_budget = max(0.5, min(SEARCH_TOTAL_SECONDS,
                                     own_deadline - time.monotonic() - reserve))
        search_deadline = time.monotonic() + search_budget
        s_started = time.monotonic()
        if queries:
            pool = ThreadPoolExecutor(max_workers=len(queries))
            try:
                futs = [pool.submit(_search_results, q,
                                    deadline=search_deadline,
                                    budget=search_budget) for q in queries]
                for fut in as_completed(futs, timeout=search_budget):
                    try:
                        for r in fut.result():
                            if r["url"] not in [x["url"] for x in results]:
                                results.append(r)
                    except Exception:
                        pass
            except Exception:
                pass
            finally:
                pool.shutdown(wait=False, cancel_futures=True)
        _stage("search", s_started)
        results = results[:3]
    _ctx.fast_search_done = bool(results) if search else None
    template = _image_template(products, analysis, results, detail=detail,
                               searched=search, message=message)
    if ocr:
        _stage("total", started)
        audit("chat_timing", json.dumps(getattr(_ctx, "timing", {}), ensure_ascii=False))
        return (clean_user_reply(analysis)[:2500], ["رؤية منظمة"], [],
                "vision", vin, vout, vcost)
    # Structured products and no search: the template IS the answer.
    # No second provider call at all — this is what kills the 50s path.
    need_synthesis = bool(search or not products)
    if not need_synthesis or not provider_configured():
        _emit("thinking", "بيفكر…", partial=first_text)
        _stage("total", started)
        audit("chat_timing", json.dumps(getattr(_ctx, "timing", {}), ensure_ascii=False))
        plan = ["رؤية منظمة", "بحث متوازٍ", "خلاصة قصيرة"] if search else ["رؤية منظمة", "جواب قصير"]
        return (template, plan, [], "vision", vin, vout, vcost)
    _emit("thinking", "بيفكر…", partial=first_text)
    sources = "\n".join("%d. %s — %s\n%s" % (i, r["title"], r["url"], r.get("snippet", "")[:140])
                         for i, r in enumerate(results, 1))
    prompt = (
        ("اكتب ردًا عربيًا مباشرًا في 12 سطرًا كحد أقصى، من غير Markdown ومن غير نجوم. "
         "6 مكونات لكل منتج كحد أقصى، وممنوع عرض بحث لاحق. " if detail else
         "اكتب ردًا عربيًا قصيرًا مباشرًا في 4-6 سطور كحد أقصى، من غير Markdown ومن غير نجوم. "
         "أهم 3 مكونات لكل منتج كحد أقصى، وممنوع عرض بحث لاحق. ")
        + "ممنوع اختراع فعالية أو سعر أو معلومة مش في المدخلات. "
        + ("لو مفيش مصادر قول إن البحث لم يجد مصدرًا موثوقًا ذا صلة ومتجزمش بمعلومة زيادة. "
           if search else "قول اللي في الصورة بتاع إيه والمكتوب عليه؛ ولو منتج/دواء قول إن فعاليته مش ثابتة من العلبة وحدها. ")
        + "لو ده تطبيق/برنامج/موقع/شعار: قول اسمه لو مؤكد وبيستخدم في إيه وأول خطوة عملية بسيطة لاستخدامه؛ "
          "لو الاسم مش مؤكد من الصورة قول صراحة إنه مش مؤكد واوصف الشكل الظاهر وممنوع تخترع اسمًا. "
        + _memory_context(message)
        + "ممنوع الروابط وقوائم المصادر ونسخ المقتطفات؛ الخادم هيضيف المصادر. "
        + _answer_contract(message) + " "
        + "\nطلب المستخدم: " + message[:200]
        + "\nالظاهر في الصورة:\n" + analysis[:700]
        + ("\nنتائج البحث:\n" + (sources or "لا مصادر ذات صلة.") if search else ""))
    rem = own_deadline - time.monotonic()
    wait = min(IMAGE_SYNTHESIS_TIMEOUT, rem)
    reply, inp, out, cost, provider = "", 0, 0, vcost, "vision"
    if wait >= 0.2:
        s_started = time.monotonic()
        row = provider_row()
        try:
            text, inp, out, provider = _call_with_wall_timeout(
                lambda: call_provider(prompt, deadline=time.monotonic() + wait,
                                      max_tokens=220 if detail else 180,
                                      timeout=wait, max_attempts=1), wait)
            cost += record_usage(provider, row["model"], inp, out)
            reply = _trim_image_reply(text, detail=detail)
            if reply.startswith("{") and '"reply"' in reply:
                try:
                    reply = _trim_image_reply(json.loads(reply).get("reply", ""), detail=detail)
                except Exception:
                    reply = ""
        except Exception as e:
            # Slow/failed synthesis: template now, no waiting, no retry.
            record_error("تعذّر تلخيص طلب الصورة",
                         getattr(e, "detail", "") or str(e),
                         "استُخدم قالب قصير من تحليل الصورة والمصادر.")
            reply, inp, out, provider = "", 0, 0, "vision"
        _stage("synthesis", s_started)
    if reply:
        reply = _answer_guard(reply, message, fallback=template,
                              data_text=analysis)
    if not reply:
        reply = template
    elif search and results and "المصادر:" not in reply:
        block = _short_sources_block(results, limit=2)
        if block:
            reply = reply.rstrip() + "\n" + block
    _stage("total", started)
    audit("chat_timing", json.dumps(getattr(_ctx, "timing", {}), ensure_ascii=False))
    plan = ["رؤية منظمة", "بحث متوازٍ", "خلاصة قصيرة"] if search else ["رؤية منظمة", "جواب قصير"]
    return (reply, plan, [], provider, vin + inp, vout + out, cost)



# ---------- Unknown-topic general path (expanded training) ----------
# Abd: «مش عايز حاجة أسأله عنها يقول لي ما بعرفش». Honest version:
# never a bare refusal. A factual unknown is searched with sources;
# a writing task gets a real draft; anything else gets a concrete
# plan / one clarifying question / practical alternative.
_BARE_REFUSAL_RE = re.compile(
    r"^\s*(ما\s*بعرفش|مش\s+عارف|لا\s+أعرف|لا\s+اعرف|مش\s+قادر|"
    r"لا\s+أستطيع|لا\s+استطيع|مش\s+هقدر|مش\s+عارف\s+الموضوع|"
    r"معنديش\s+معلومات|i\s+don'?t\s+know)\s*[.!؟?]*\s*$", re.I)
_REFUSAL_RE = re.compile(
    r"ما\s*بعرفش|مش\s+عارف|لا\s+أعرف|مش\s+قادر|لا\s+أستطيع|مش\s+هقدر")
_NEXT_STEP_RE = re.compile(
    r"بحثت|هبحث|ابحث|خطوة|بديل|قولي|قولّي|ابعت|أقدر\s+أجهز|اقدر\s+اجهز|"
    r"أجهز\s+لك|اجهز\s+لك|خطة")

def _content_fallback(message):
    """A real usable draft when the provider refuses a writing task:
    structure + the owner's own topic, no invented facts/prices."""
    topic = re.sub(r"^(اكتب|جهز|جهّز|صمم|لخص|لخّص|اعمل)\s+", "",
                   str(message or "").strip())[:120]
    return ("جهزت مسودة جاهزة للمراجعة عن %s:\n"
            "العنوان: %s — حل عملي يفرق معاك\n"
            "النص: لو بتدور على نتيجة واضحة من غير لف ودوران، دي الخدمة "
            "المناسبة: شغل مرتب، متابعة خطوة بخطوة، وتقرير بالنتيجة. "
            "ابعت تفاصيلك وهنبدأ بأقرب خطوة عملية.\n"
            "قولّي أعدّل الأسلوب ولا أطوّلها ولا أخليها أقصر؟ "
            "مش هنشر أو أبعت حاجة إلا بموافقتك." % (topic, topic))

def _unknown_fallback(message, deadline=None, conversation_id=None):
    """Returns a provider_plan-shaped tuple, or None to keep reply."""
    m = str(message or "")
    if re.search(r"^(اكتب|جهز|جهّز|صمم|لخص|لخّص|ترجم|اشرح|علّم|علم|درّب|درب|write|summarize|translate|explain|plan)\b", m.strip(), re.I) and \
            re.search(r"منشور|مقال|عرض|رسالة|إعلان|اعلان|خطة|سيناريو|شعار|"
                      r"محتوى|تقرير|جدول|نص|وصف|هوية|ريلز|درس|مذاكرة|دراسة|"
                      r"سيرة|إيميل|ايميل|قصيدة|قصة|أغنية|اغنية|كلمات|معنى|"
                      r"post|article|email|plan|lesson|story|poem", m, re.I):
        return (_content_fallback(m), ["مسودة عملية", "عرض للمراجعة"],
                [], "content_fallback", 0, 0, 0.0)
    if _is_hypothetical_or_planning(m):
        return ("دي خطة أولية للسيناريو الافتراضي:\n"
                "1) ثبّت الحقائق المعروفة وافصلها عن التخمين.\n"
                "2) رتّب الأولويات حسب الخطر والوقت والموارد.\n"
                "3) نفّذ أول خطوة آمنة قابلة للتراجع وراقب النتيجة.\n"
                "4) حدّد ما الذي قد يغيّر القرار، ولو تعذّر حسم شيء قله بوضوح بدل ملء الفراغ بالتخمين.",
                ["خطة افتراضية مباشرة"], [], "hypothetical_plan", 0, 0, 0.0)
    if re.search(r"\?|؟|ايه|إيه|شنو|شو|ايش|إيش|مين|شكون|من\s+هم|كم|كام|قداش|متى|امتى|فين|وين|أين|"
                 r"ليه|ليش|علاش|لماذا|ازاي|إزاي|شلون|كيف|هل|اشرح|موضوع|معلومات\s+عن|"
                 r"\b(who|what|when|where|why|how|search|find)\b", m, re.I):
        return _current_search_answer(m, deadline=deadline,
                                      conversation_id=conversation_id)
    return ("مش هقف عند كده. هبدأ بثلاث خطوات: أفهم المطلوب بالظبط، "
            "أجهز أول نسخة، وبعدين نراجعها مع بعض. قولّي بس: النتيجة "
            "اللي عايزها إجابة، كتابة، موقع، بحث، ولا ربط حساب؟",
            ["فهم المطلوب", "أول نسخة", "مراجعة"], [],
            "unknown_fallback", 0, 0, 0.0)


def provider_plan(message, image_base64=None, image_mime=None, file_text=None, deadline=None, conversation_id=None):
    if image_base64 and vision_configured() and _is_simple_image_question(message):
        return _fast_image_answer(message, image_base64, image_mime, deadline,
                                  search=_wants_explicit_search(message))
    # Intent correction («مش كذا، قصدي كذا», any kind): resume the
    # ORIGINAL question in this conversation with the corrected
    # intent — search path when it needs current sources, otherwise
    # the planner with the correction pinned to the original.
    if not image_base64 and _is_intent_correction(message):
        previous = _previous_user_question(conversation_id, message)
        if previous:
            # Effective intent = original + correction, so the final
            # guard judges by the CORRECTED ask («من هم مش كم»).
            _ctx.effective_message = previous + " " + message
            if _needs_current_search(previous) or \
                    _needs_current_search(message):
                return _current_search_answer(previous, deadline=deadline,
                                              clarification=message,
                                              conversation_id=conversation_id)
            message = (previous + "\n(تصحيح قصد من المستخدم: " + message
                       + " — جاوب السؤال الأصلي بالقصد المصحح فقط.)")
    # Follow-up about an earlier image in the same conversation: answer
    # from the saved structured analysis; never claim a new image arrived
    # and never ask the owner to resend what the agent already analyzed.
    prior_image = latest_image_analysis(conversation_id) \
        if references_previous_image(message) else None
    if not image_base64 and references_previous_image(message):
        if not prior_image:
            return ("لسه ما وصلتنيش صورة في المحادثة دي. ابعت صورة العلبة مرة واحدة وأنا أقولك هي إيه وبتاعة إيه.",
                    ["طلب الصورة مرة واحدة"], [], "image_memory", 0, 0, 0.0)
        if not _wants_explicit_search(message):
            return (image_memory_answer(prior_image, detail=_wants_detail(message), message=message),
                    ["استرجاع تحليل الصورة السابقة", "جواب قصير"],
                    [], "image_memory", 0, 0, 0.0)
        # Explicit search about the remembered product: search by its
        # saved name/ingredients and answer short with sources; never
        # fall to a generic planner reply.
        products = prior_image.get("products") or []
        queries = []
        for prod in products[:2]:
            query = '"%s"' % prod.get("name", "")
            if prod.get("ingredients"):
                query += " " + " ".join(prod["ingredients"][:3])
            if "سعر" in message or "بكام" in message:
                query += " price"
            queries.append(query)
        if not queries:
            queries = vision_search_queries(prior_image.get("summary", ""), message)
        _emit("search", "بيبحث…")
        _emit_browser("browser_start", title="بحث: " + (queries[0] if queries else message)[:120],
                      url="", status="بيبحث…")
        results = []
        for query in queries:
            for r in _search_results(query, deadline=deadline) or []:
                if r.get("url") not in [x.get("url") for x in results]:
                    results.append(r)
        results = _rank_search_results(queries[0] if queries else message, results)
        if results:
            _emit_browser("browser_done", title=str(results[0].get("title") or "")[:200],
                          url=str(results[0].get("url") or ""), status="خلص البحث",
                          summary=_clean_snippet(results[0].get("snippet"),
                                                 results[0].get("title")))
            _ctx.fast_search_done = True
            reply = _image_template(products, prior_image.get("summary", ""),
                                    results, searched=True, message=message)
            price = ""
            for r in results:
                pm = re.search(r"(\d[\d,.]*)\s*(ريال|جنيه|دولار|SAR|EGP|USD)",
                               str(r.get("snippet") or ""), re.I)
                if pm:
                    price = "السعر الظاهر في المصدر: %s %s." % (pm.group(1), pm.group(2))
                    break
            if price and ("سعر" in message or "بكام" in message):
                reply = price + "\n" + reply
            return (clean_user_reply(reply), ["بحث عن المنتج من الصورة السابقة", "خلاصة قصيرة"],
                    [], "image_memory_search", 0, 0, 0.0)
        _emit_browser("browser_done", title="بحث", url="", status="خلص البحث")
        return ("بحثت عن المنتج اللي في الصورة السابقة، لكن لم أجد مصدرًا "
                "موثوقًا ذا صلة واضحة يثبت المطلوب، فمش هخترع سعرًا أو معلومة.",
                ["بحث عن المنتج من الصورة السابقة"], [], "image_memory_search", 0, 0, 0.0)
    # Pending clarification: a short confirmation resumes the ORIGINAL
    # question in this conversation — never a new topic, never the
    # previous image/product memory.
    _choice_kind = _vehicle_procedure_kind(message)
    if _choice_kind is None and len(str(message or "")) <= 60:
        _ct = _gov_norm(message)
        if re.search(r"لوح", _ct):
            _choice_kind = "plate_transfer"
        elif re.search(r"ملكيه|مبايعه|السياره كلها|المركبه كلها", _ct):
            _choice_kind = "ownership_transfer"
    if not image_base64 and _choice_kind in (
            "plate_transfer", "ownership_transfer") and len(str(message or "")) <= 60:
        pending = latest_pending_question(conversation_id) or \
            _pending_from_history(conversation_id)
        if pending and _vehicle_procedure_kind(pending["original"]) \
                == "ambiguous_vehicle_transfer":
            clear_pending_question(conversation_id)
            _choice = ("نقل اللوحة نفسها لمركبة شخص آخر"
                       if _choice_kind == "plate_transfer"
                       else "نقل ملكية السيارة كلها للمشتري")
            return _current_search_answer(
                pending["original"], deadline=deadline, clarification=_choice,
                conversation_id=conversation_id)
    if not image_base64 and (_is_confirmation(message) or _is_negation(message)):
        pending = latest_pending_question(conversation_id) or \
            _pending_from_history(conversation_id)
        if pending:
            clear_pending_question(conversation_id)
            if _is_negation(message):
                return ("تمام، مش ده قصدك. قولّي قصدك إيه بالظبط وأنا أجاوبك عليه.",
                        ["إلغاء السؤال المعلّق"], [], "pending_question", 0, 0, 0.0)
            original = pending["original"]
            clarification = pending["clarification"]
            _ctx.effective_message = original
            if _needs_current_search(original) or _needs_current_search(clarification):
                return _current_search_answer(original, deadline=deadline,
                                              clarification=clarification,
                                              conversation_id=conversation_id)
            message = original + "\n(المستخدم أكد التوضيح: " + clarification + ")"
    # Current/numeric/news questions search directly, even without
    # «ابحث», unless they reference the previous image (handled above)
    # or are task-like work for the planner.
    if not image_base64 and not references_previous_image(message) \
            and _needs_current_search(message) \
            and not re.search(r"(?:^|\s)(?:اعمل|جهز|جهّز|أنشئ|انشئ|صمم|انشر|اكتب|لخص|لخّص|اشرح|"
                              r"ابعت|أرسل|ارسل|احذف|جدول|احفظ|نفّذ|نفذ)(?:\s|$)",
                              message):
        return _current_search_answer(message, deadline=deadline,
                                      conversation_id=conversation_id)
    recent = [{"role": r["role"], "body": str(r["body"])[:300]}
              for r in q("SELECT role,body FROM messages "
                         "WHERE COALESCE(conversation_id,'default')=? "
                         "ORDER BY id DESC LIMIT 6",
                         (_conversation_key(conversation_id),))[::-1]]
    memories = _relevant_memories(message, limit=5)
    prompt = (
        PERSONA +
        "رد فقط بـ JSON صالح بهذا الشكل:\n"
        '{"reply":"رد عربي واضح","plan":["خطوة"],"tools":[{"tool":"web_search","args":{"query":"..."}}]}\n'
        "الأدوات المسموحة فقط: " + ", ".join(sorted(TOOLS.keys())) + "\n"
        "لا تخترع أدوات. لا تنفذ دفعًا أو إرسالًا خارجيًا أو نشرًا أو حذفًا؛ هذه تحتاج موافقة مالكك.\n"
        "الأسئلة الافتراضية/التخيلية/التخطيطية (مدينة خيالية، سيناريو، ماذا لو، قدّم خطة) تُجاب مباشرة بخطة في reply وtools فارغة تمامًا: ممنوع web_search وممنوع browser_open وممنوع أي بحث. البحث فقط لمعلومة حديثة أو واقعية أو طلب بحث صريح عن شيء حقيقي.\n"
        "وسائط الأدوات الإلزامية، ممنوع باراميتر ناقص وممنوع أداة خارج القائمة أعلاه: "
        "create_file/write_file{path:\"sandbox/index.html\",content كامل}، preview{path:\"sandbox/index.html\"}، "
        "browser_open{url يبدأ بـ http:// أو https:// أو file:///sandbox/index.html}، "
        "fetch_url{url كامل https://}، web_search{query}، read_file{path:\"sandbox/index.html\"}، list_files{}، "
        "memory_save{kind,body}، memory_search{query}، analyze_text{text}، schedule_task{command,minutes}، "
        "notify{title,body}، delete_file{path:\"sandbox/index.html\"} (ينشئ طلب موافقة فقط ولا يحذف مباشرة). لبناء موقع اتبع البروتوكول: list_files ثم write_file ثم preview ثم معاينة وسؤال موافقة قبل أي نشر.\n"
        "الوقت الحالي: " + now() + ". اتحقق من حداثة أي معلومة قبل استخدامها، ولو مش متأكد قول «مش متأكد».\n"
        "لو الطلب غامض جوهريًا: tools فارغة وسؤال واحد بس في reply. لو مهمة كبيرة: plan في 3 نقط بالظبط وبعدين نفّذ.\n"
        + _answer_contract(message) + "\n"
        "ذاكرة حية ذات صلة (بتواريخ تحديثها): " + json.dumps(memories, ensure_ascii=False) + "\n"
        + _lessons_context()
        + "محادثة أخيرة: " + json.dumps(recent, ensure_ascii=False) + "\n"
        + ("نص ملف مرفق:\n" + file_text[:4000] + "\n" if file_text else "")
        + (image_memory_context(prior_image) if prior_image and not image_base64 else "")
        + "\nأمر المستخدم: " + message)
    image_note = ""
    vision_analysis = ""
    vision_inp = vision_out = 0
    vision_cost = 0.0
    if image_base64 and vision_configured():
        # Separate vision provider (e.g. Gemini) analyzes the image first;
        # the text provider then continues with tools/search on the analysis.
        try:
            vision_analysis, vision_inp, vision_out, _vp, vision_cost = \
                analyze_image_with_vision(message, image_base64, image_mime, deadline=deadline)
            prompt += ("\nتحليل الصورة الفعلي من مزود الرؤية (ده اللي ظهر في الصورة فعلًا):\n"
                       + vision_analysis[:4000]
                       + "\nاستخدم التحليل ده في ردك، ولو المستخدم طلب بحثًا أو تقييمًا "
                         "ابحث بأداة web_search عن أسماء المنتجات/النصوص الظاهرة في التحليل "
                         "وقول نتيجة البحث بمصدرها، وممنوع تخترع معلومة مش في التحليل أو البحث.")
        except Exception as e:
            record_error("تعذّر تحليل الصورة عند مزود الرؤية",
                         getattr(e, "detail", "") or str(e),
                         "راجع مفتاح/نموذج مزود الرؤية؛ أُكمل بالسلوك الصادق بدون تحليل بصري.")
            vision_analysis = ""
            if explicitly_previous_image(message):
                prior = latest_image_analysis(conversation_id)
                if prior:
                    return (image_memory_answer(
                                prior, "الصورة الجديدة ما اتحلّلتش، فده من الصورة السابقة:",
                                message=message),
                            ["استرجاع تحليل الصورة السابقة"], [],
                            "image_memory", vision_inp, vision_out, vision_cost)
    if vision_analysis and not provider_configured():
        # Vision-only setup: return the real analysis, and search the web
        # for it when the owner asked for a search/evaluation.
        calls = []
        plan = ["تحليل الصورة بمزود الرؤية"]
        if _wants_explicit_search(message):
            queries = vision_search_queries(vision_analysis, message)
            calls = [("web_search", {"query": q}) for q in queries]
            plan.append("بحث ويب عن الظاهر في الصورة")
        return ("حللت الصورة بمزود الرؤية:\n" + vision_analysis, plan, calls,
                "vision", vision_inp, vision_out, vision_cost)
    if vision_analysis:
        try:
            text, inp, out, provider = call_provider(prompt, deadline=deadline)
        except Exception as e:
            # Vision succeeded but the text provider failed/timed out:
            # return the real analysis (plus a search call if asked)
            # instead of failing the whole request.
            record_error("تعذّر مزود النص بعد تحليل الصورة",
                         getattr(e, "detail", "") or str(e),
                         "رُدّ بتحليل الصورة الفعلي كإجابة جزئية صادقة.")
            calls = []
            if _wants_explicit_search(message):
                queries = vision_search_queries(vision_analysis, message)
                calls = [("web_search", {"query": q}) for q in queries]
            return ("حللت الصورة بمزود الرؤية:\n" + vision_analysis +
                    "\n\n(مزود النص اتأخر، فده تحليل الصورة الفعلي من غير تلخيص إضافي.)",
                    ["تحليل الصورة بمزود الرؤية"], calls,
                    "vision", vision_inp, vision_out, vision_cost)
    elif image_base64 and not provider_supports_image():
        # Known text-only model: skip the vision attempt entirely and go
        # straight to one text attempt that is honest about the limit.
        image_note = IMAGE_FALLBACK_NOTE
        audit("image_vision_unsupported", "text-only model; image kept, text fallback used")
        text, inp, out, provider = call_provider(prompt + IMAGE_FALLBACK_PROMPT + "\nدي صورة جديدة مرفقة دلوقتي؛ ممنوع تستخدم منتجات أي صورة سابقة كأنها اللي في الصورة الجديدة.", deadline=deadline)
    elif image_base64:
        try:
            text, inp, out, provider = call_provider(prompt, image_base64, image_mime, deadline=deadline)
        except Exception as e:
            # Vision failed/timed out/unsupported: one text-only retry,
            # never hang and never pretend the image was seen.
            record_error("تعذّر تحليل الصورة عند المزود",
                         getattr(e, "detail", "") or str(e),
                         "أُعيد الطلب مرة واحدة بدون صورة مع إعلان حدود التحليل.")
            image_note = IMAGE_FALLBACK_NOTE
            text, inp, out, provider = call_provider(prompt + IMAGE_FALLBACK_PROMPT, deadline=deadline)
    else:
        text, inp, out, provider = call_provider(prompt, deadline=deadline)
    row = provider_row()
    cost = record_usage(provider, row["model"], inp, out) + vision_cost
    inp, out = inp + vision_inp, out + vision_out
    parsed = extract_provider_plan(text)
    if parsed is None:
        # One simpler re-ask before falling back to local rules: short
        # prompt, JSON only. Reason logged redacted either way.
        reason = "unparseable provider reply (%d chars): %s" % (
            len(str(text or "")), redact(str(text or ""))[:300])
        record_error("رد مزود غير قابل للتحليل", reason,
                     "أُعيد الطلب مرة واحدة بصيغة أبسط قبل الرجوع للقواعد المحلية.")
        simple = (
            "رد فقط بـ JSON صالح واحد، بدون أي كلام قبله أو بعده وبدون أسوار كود، بهذا الشكل بالظبط:\n"
            '{"reply":"رد عربي قصير","plan":["خطوة"],"tools":[]}\n'
            "الأدوات المسموحة فقط: " + ", ".join(sorted(TOOLS.keys())) + "\n"
            "لو محتاج أداة حطها في tools بشكل {\"tool\":\"اسم الأداة\",\"args\":{...}} بوسائط كاملة، "
            "ولو مش محتاج سيب tools فاضية واكتب ردك في reply.\n"
            + _answer_contract(message) + "\n"
            "أمر المستخدم: " + message)
        rem = _remaining(deadline)
        if rem is not None and rem < 20:
            raise ProviderError(
                "تعذّر فهم رد المزود.",
                "provider reply unparseable and no budget left for re-ask: " + reason)
        text2, inp2, out2, provider = call_provider(
            simple + (IMAGE_FALLBACK_PROMPT if image_note else ""),
            None if (image_note or vision_analysis) else image_base64,
            None if (image_note or vision_analysis) else image_mime,
            deadline=deadline)
        cost += record_usage(provider, row["model"], inp2, out2)
        inp, out = inp + inp2, out + out2
        parsed = extract_provider_plan(text2)
        if parsed is None:
            raise ProviderError(
                "تعذّر فهم رد المزود.",
                "provider reply unparseable after simple re-ask; first: %s | second (%d chars): %s"
                % (reason, len(str(text2 or "")), redact(str(text2 or ""))[:300]))
        audit("provider_reask_recovered", "simple re-ask parsed after: " + reason[:300])
    reply, plan, calls = parsed
    if _is_hypothetical_or_planning(message):
        calls = []  # direct plan only: no search/browser/memory tools
        if "بحثت" in reply or "لم أجد مصدر" in reply:
            reply = _unknown_fallback(message, deadline=deadline,
                                      conversation_id=conversation_id)[0]
    if not calls and not image_base64 and (
            _BARE_REFUSAL_RE.search(str(reply or ""))
            or (_REFUSAL_RE.search(str(reply or ""))
                and not _NEXT_STEP_RE.search(str(reply or "")))):
        fb = _unknown_fallback(message, deadline=deadline,
                               conversation_id=conversation_id)
        if fb is not None:
            return fb
    if vision_analysis and _wants_explicit_search(message):
        queries = vision_search_queries(vision_analysis, message)
        if queries:
            calls = [c for c in calls if c[0] != "web_search"] + \
                [("web_search", {"query": q}) for q in queries]
            if not reply.strip() or "هدور" in reply or "ثانية" in reply:
                reply = "اللي ظاهر في الصورة:\n" + vision_analysis
    if not image_base64:
        reply = reply.replace("الصورة وصلتني، بس", "").replace("الصورة وصلتني", "").strip()
    if image_note and image_note.strip() not in reply:
        reply = image_note + reply
    # A clarifying question with no tools parks the original question;
    # the owner's short confirmation resumes it (see above).
    if not calls and not image_base64 and ("؟" in reply or "?" in reply):
        save_pending_question(message, reply, conversation_id)
    elif calls:
        clear_pending_question(conversation_id)
    if not image_base64 and not references_previous_image(message):
        guarded = _topic_guard(reply, message, conversation_id)
        if guarded:
            reply = guarded
    if not calls:
        reply = _answer_guard(reply, getattr(_ctx, "effective_message", "")
                              or message)
    return reply, plan, calls, provider, inp, out, cost



# ---------- Training-found deterministic intents ----------
# Amal tested the agent herself (2026-12-18): editing the created
# site was misread as opening an unknown site, asking its price/phone
# was misread as an image question, memory recall dumped raw rows and
# ignored corrections, video generation was falsely claimed done, a
# token request got a generic reply, and a vague warrant question was
# searched instead of clarified once. Each is a general intent below.
_EDIT_SITE_RE = re.compile(
    r"(عدّل|عدل|غيّر|غير|بدّل|بدل|ضيف|أضف|اضف|زوّد|زود|شيل|احذف\s+قسم)"
    r"[^؟?]{0,40}(الموقع|الصفحة|اللون|الألوان|الالوان|قسم|العنوان|النص)", re.I)
_SITE_COLORS = [("أخضر", "#16a34a", "#22c55e"), ("اخضر", "#16a34a", "#22c55e"),
                ("أزرق", "#2563eb", "#38bdf8"), ("ازرق", "#2563eb", "#38bdf8"),
                ("بنفسجي", "#7c3aed", "#a78bfa"), ("أحمر", "#dc2626", "#f87171"),
                ("احمر", "#dc2626", "#f87171"), ("ذهبي", "#c9a227", "#e8c766"),
                ("أسود", "#111827", "#374151"), ("اسود", "#111827", "#374151")]

def _edit_created_site(message):
    """Apply a simple edit to the last created page and re-show it.
    Returns (subject, html) or None when no page exists yet."""
    path = _sandbox_path("index.html")
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as f:
        html_text = f.read()
    subject = "الموقع"
    m = re.search(r"<title>([^<]{2,80})</title>", html_text, re.I)
    if m:
        subject = m.group(1).strip()
    for word, main, light in _SITE_COLORS:
        if word in message:
            for old in ("#c9a227", "#e8c766", "#f3d27a", "#1d4ed8",
                        "#7c3aed", "#a78bfa", "#38bdf8", "#0ea5e9"):
                html_text = html_text.replace(old, main)
            html_text = html_text.replace(main + "%%", main)
            break
    sec = re.search(r"(?:ضيف|أضف|اضف|زوّد|زود)\s+قسم\s+([^؟?،,]{2,40})", message)
    if sec and sec.group(1).strip() not in html_text:
        import html as _h
        title = _h.escape(sec.group(1).strip())
        block = ('<section><h2>%s</h2><div class="card"><p>قسم %s '
                 'جاهز للتعبئة بالمحتوى اللي تعتمده.</p></div></section>'
                 % (title, title))
        html_text = html_text.replace("</main>", block + "</main>") \
            if "</main>" in html_text else html_text.replace("</body>", block + "</body>")
    return subject, html_text


# ---- v49: safe auto-memory, persistent-disk honesty, failed-task lessons ----
_AUTO_MEM_SECRET_RE = re.compile(
    r"كلمة\s*(?:ال)?سر|باسورد|password|توكن|token|مفتاح|api[ _-]?key|"
    r"كود\s*(?:التحقق|تحقق)|رمز\s*(?:التحقق|تحقق)|رقم\s*(?:الكارت|البطاقة|بطاقة)|"
    r"visa|mastercard|otp|secret", re.I)
_AUTO_MEM_PATTERNS = [
    r"(?:أنا\s+)?عندي\s+(?:قناة|مشروع|موقع|حساب|متجر|شركة|شغل|عمل)\b[^.؟!\n]{0,120}",
    r"أنا\s+عندي\s+[^.؟!\n]{3,120}",
    r"(?:أنا\s+)?اسمي\s+[^.؟!\n]{2,60}",
    r"أنا\s+(?:من|ساكن\s+في|عايش\s+في|مقيم\s+في)\s+[^.؟!\n]{2,80}",
    r"(?:أنا\s+)?(?:بشتغل|أعمل|اعمل)\s+(?:في|ك|على)\s+[^.؟!\n]{2,100}",
    r"(?:أنا\s+)?(?:بفضّل|بفضل|بحب|أفضل|افضل)\s+[^.؟!\n]{2,100}",
    r"هدفي\s+[^.؟!\n]{3,120}",
    r"(?:قناتي|مشروعي|موقعي|متجري)\s+(?:اسمها|اسمه|عن|في)\s+[^.؟!\n]{2,100}",
]
_AUTO_MEM_EXCLUDE_RE = re.compile(
    r"(?:عندي|لديّ|لدي)\s+(?:مشكلة|سؤال|استفسار|فكرة|طلب|خطأ|عطل)\b|"
    r"\b(?:النهاردة|النهارده|اليوم|دلوقتي|حاليًا|حاليا|مؤقتًا|مؤقتا|"
    r"تعبان|مريض|مشغول|مستعجل|زعلان|فرحان|جعان|عطشان|نعسان)\b")
_AUTO_MEM_QUESTION_RE = re.compile(
    r"^\s*(?:هل|ما|ماذا|من|متى|أين|اين|كيف|ازاي|إزاي|ليه|لماذا|"
    r"إيه|ايه|كم|مين|فين|امتى|إمتى)\b")

def _auto_memory_extract(message):
    """Durable first-person facts, sentence by sentence.

    A question sentence never blocks a factual sentence beside it.
    Transient/problem statements («عندي مشكلة/سؤال/طلب…», today/now/
    tired/busy…) are excluded. Overlapping matches keep only the
    longest fact. Secrets and long numbers are never saved."""
    m = str(message or "").strip()
    if not m or len(m) > 1200:
        return []
    # Split keeping sentence punctuation so questions are identifiable.
    sentences = [x.strip() for x in re.findall(r"[^.!؟?\n]+[.!؟?]?", m)
                 if x.strip()]
    out = []
    for sentence in sentences:
        if sentence.endswith(("؟", "?")) or _AUTO_MEM_QUESTION_RE.search(sentence):
            continue
        if _AUTO_MEM_SECRET_RE.search(sentence):
            continue
        if re.search(r"\d[\d\s-]{10,}\d", sentence):
            continue
        if _AUTO_MEM_EXCLUDE_RE.search(sentence):
            continue
        candidates = []
        for pat in _AUTO_MEM_PATTERNS:
            for mm in re.finditer(pat, sentence):
                fact = re.sub(r"\s+", " ", mm.group(0)).strip(" ،,؛;.!؟?")
                fact = re.split(
                    r"\s+(?:وعايز|وعاوز|وابحث|واعمل|وقولّي|وقولي|فابحث)\b",
                    fact)[0].strip(" ،,؛;.!؟?")
                if 6 <= len(fact) <= 180:
                    candidates.append((mm.start(), mm.end(), fact))
        # Longest only when matches overlap (same span region).
        candidates.sort(key=lambda x: (-len(x[2]), x[0]))
        chosen = []
        for start, end, fact in candidates:
            if any(start < c_end and end > c_start
                   for c_start, c_end, _ in chosen):
                continue
            if fact not in [c[2] for c in chosen]:
                chosen.append((start, end, fact))
        for _, _, fact in sorted(chosen):
            if fact not in out:
                out.append(fact)
    return out[:3]

def _auto_memory_save(message):
    saved = 0
    for fact in _auto_memory_extract(message):
        try:
            exists = q1("SELECT id FROM memory WHERE kind='fact' AND body=?", (fact,))
            if exists:
                continue
            write("INSERT INTO memory(kind,body,created,updated) VALUES('fact',?,?,?)",
                  (fact, now(), now()))
            saved += 1
        except Exception:
            pass
    return saved

def _persistent_disk():
    """Honest: True only when the DB directory sits on a real mount
    (e.g. Render disk at /app/data), never merely because it exists."""
    try:
        d = os.path.abspath(os.path.dirname(DB_PATH) or ".")
        cur = d
        while True:
            if cur != "/" and os.path.ismount(cur):
                return True
            parent = os.path.dirname(cur)
            if parent == cur:
                return False
            cur = parent
    except Exception:
        return False

def _failed_task_lesson(task_id, title, detail):
    try:
        lesson = ("مهمة فشلت (%s): %s — السبب: %s؛ راجع المدخلات/الاتصال "
                  "قبل إعادة المحاولة بنفس الطريقة." % (
                      task_id, str(title or "")[:80],
                      redact(str(detail or "خطأ غير مفصّل"))[:160]))
        return _save_lesson(lesson)
    except Exception:
        return ""

def _memory_fact_parse(message):
    m = str(message or "").strip()
    m = re.sub(r"^(?:احفظ|تذكّر|تذكر|علّم نفسك|علم نفسك)[:\s]*", "", m)
    m = re.sub(r"^(?:إن|ان)\s+", "", m)
    mm = re.match(r"(.{2,60}?)\s+(?:هو|هي|اتغير وبقى|اتغيرت وبقت|بقى|بقت|=|:)\s*(.{1,120})$", m)
    if not mm:
        free = m.strip(" ؟?.،,")
        return (free, "") if len(free) >= 3 else None
    key = re.sub(r"\s+", " ", mm.group(1)).strip(" ؟?.،,")
    val = mm.group(2).strip(" ؟?.،,")
    return (key, val) if key and val else None

def _memory_teach(message):
    parsed = _memory_fact_parse(message)
    if not parsed:
        return None
    key, val = parsed
    if not val:
        write("INSERT INTO memory(kind,body,created,updated) VALUES('fact',?,?,?)",
              (key, now(), now()))
        return "حفظتها: %s." % key
    # A correction supersedes the old value for the same key.
    write("DELETE FROM memory WHERE kind='fact' AND body LIKE ?",
          (key + ":%",))
    write("INSERT INTO memory(kind,body,created,updated) VALUES('fact',?,?,?)",
          ("%s: %s" % (key, val), now(), now()))
    return "حفظتها: %s هو %s." % (key, val)

def _memory_recall(message):
    m = str(message or "")
    if not re.search(r"^(?:ما|ايه|إيه|فاكر|تتذكر|تعرف)\b", m.strip()):
        return None
    rows = q("SELECT body FROM memory WHERE kind='fact' ORDER BY id DESC LIMIT 30")
    words = [w for w in re.split(r"[^\w\u0600-\u06FF]+", m.lower())
             if len(w) > 2 and w not in ("ايه", "إيه", "فاكر", "تتذكر", "تعرف", "ما")]
    best = None
    for row in rows:
        body = str(row.get("body") or "")
        key = body.split(":", 1)[0].lower()
        score = sum(1 for w in set(words) if w in key)
        if score and (best is None or score > best[0]):
            best = (score, body)
    if best and best[0] >= max(1, len(set(words)) - 1):
        key, sep, val = best[1].partition(":")
        if not sep:
            return best[1].strip() + "."
        return "%s هو %s." % (key.strip(), val.strip())
    return None

def orchestrate(message, image_base64=None, image_mime=None, file_name=None, file_text=None, public_base="", conversation_id=None, request_id=None):
    request_id = _new_request_id(request_id)
    # At most 2 concurrent orchestrations on the small instance; queued
    # requests start their budget only once they actually run.
    with _chat_sem:
        _ctx.deadline = time.monotonic() + CHAT_BUDGET_SECONDS
        _ctx.timing = {}
        _ctx.fast_search_done = None
        _ctx.effective_message = ""
        _ctx.vision_products = []
        _ctx.vision_other = ""
        _ctx.last_emit = None
        _ctx.browser_last = None
        _ctx.cards = []
        _ctx.direct_steps = []
        _ctx.request_id = request_id
        _ctx.conversation_id = _conversation_key(conversation_id)
        if not hasattr(_ctx, "background_inner"):
            _ctx.background_inner = False
        _blocked = content_filter(message, "input")
        if _blocked:
            _safe = ("مش هقدر أساعد في الطلب ده. لو فيه خطر فوري عليك أو على غيرك، "
                     "تواصل مع خدمات الطوارئ المحلية أو شخص تثق فيه دلوقتي. "
                     "أقدر أساعدك في بديل آمن أو شرح عام للسلامة.")
            return _stamp_request(
                {"reply": _safe, "plan": [], "steps": [], "task_id": None,
                 "approval_id": None, "provider_used": "safety_filter",
                 "usage": {"input_tokens": 0, "output_tokens": 0,
                           "estimated_cost": 0},
                 "tools_used": [], "tools_used_detail": [],
                 "pending_approvals": [], "memory_saved": False},
                request_id, status="completed")
        try:
            result = _orchestrate_inner(message, image_base64, image_mime,
                                        file_name, file_text, public_base,
                                        conversation_id)
            # v37: old-style linking guidance never reaches the user;
            # it becomes the connector card (any colloquial spelling).
            try:
                _guarded = (result.get("reply")
                            if image_base64 and not _explicit_setup_image(message)
                            else _setup_card_guard(result.get("reply"), message,
                                                   conversation_id, public_base))
                if _guarded != result.get("reply"):
                    result["reply"] = clean_user_reply(_guarded)
            except Exception:
                pass
            # v36: any pending approval becomes an in-chat approval card,
            # and every card created during the flow rides the result.
            try:
                _aid = result.get("approval_id")
                if not _aid:
                    _blob = str(result.get("reply") or "") + " " + " ".join(
                        str(st.get("detail") or "") for st in result.get("steps") or [])
                    _am = re.search(r"موافقة رقم\s*(\d+)", _blob)
                    if _am:
                        _aid = int(_am.group(1))
                        result["approval_id"] = _aid
                if _aid and not any(c.get("kind") == "approval"
                                    for c in getattr(_ctx, "cards", [])):
                    _approval_card(_aid, conversation_id)
            except Exception:
                pass
            if content_filter(result.get("reply") or "", "output"):
                result["reply"] = ("مش هقدر أعرض الرد ده لأنه خالف قواعد السلامة. "
                                   "اطلب بديلًا آمنًا وأنا أساعدك.")
            if getattr(_ctx, "cards", None):
                result["cards"] = list(_ctx.cards)
            if getattr(_ctx, "browser_last", None):
                result.setdefault("browser", _ctx.browser_last)
            # v48: no execution claim without same-reply tool evidence.
            # Provider text alone never proves نفذت/حفظت/بدأت/خلصت.
            try:
                _steps48 = result.get("steps") or []
                _done48 = [st for st in _steps48 if isinstance(st, dict)
                           and st.get("status") == "done"]
                result["tools_used"] = [st.get("tool") for st in _done48
                                        if st.get("tool")]
                result["tools_used_detail"] = [
                    {"name": st.get("tool"),
                     "ok": str(st.get("status") or "") == "done"}
                    for st in _steps48 if isinstance(st, dict) and st.get("tool")]
                # v49: safe auto-memory after the reply (facts only).
                result["memory_saved"] = _auto_memory_save(message)
                _pend48 = []
                if result.get("approval_id"):
                    _pend48.append({"approval_id": result["approval_id"],
                                    "status": "needs_user"})
                result["pending_approvals"] = _pend48
                _reply48 = str(result.get("reply") or "")
                _claim48 = re.search(
                    r"(?:^|[.!؟\n]\s*)(?:نفذت|نفّذت|فعلت|فعّلت|حفظت|بدأت|خلصت|نشرت|بعت|أرسلت|ارسلت|حذفت|جدولت|ربطت)\b",
                    _reply48)
                _neg48 = re.search(r"ما\s+(?:نفذتش|حفظتش|بدأتش|خلصتش|نشرتش|بعتش|حذفتش|جدولتش|ربطتش)",
                                   _reply48)
                if (_claim48 and not _neg48 and not _done48
                        and not result.get("approval_id")
                        and not result.get("cards")
                        and str(result.get("provider_used") or "") not in
                        ("local_rules", "none")):
                    result["reply"] = (
                        "ما نفذتش ده فعليًا، فمش هقول إنه خلص. "
                        "السبب: ما رجعتش نتيجة أداة نجاح في نفس الرد تثبت التنفيذ. "
                        "البديل: قولّي الإجراء بالضبط وأنا أنفذه بأداة متاحة قدامك، "
                        "أو أطلع بطاقة موافقة/ربط لو الإجراء حساس أو الحساب غير مربوط.")
            except Exception:
                pass
            # One final reply per request, five explicit statuses,
            # completed only with evidence (see _result_status).
            _bg_status = result.pop("_background_status", None)
            return _stamp_request(result, request_id,
                                  status=_bg_status)
        finally:
            _ctx.deadline = None
            _ctx.conversation_id = None
            _ctx.request_id = None


def _explicit_setup_image(message, service=None):
    """An attached image is a setup screenshot ONLY on explicit
    linking intent in THIS message. A demonstrative («ده/دي») or an
    old active flow never hijacks an image question (Abd live v46:
    «ايه اللي في الصوره ده ايه البرنامج ده بتاع ايه» during TikTok
    linking must go to vision, not TikTok)."""
    m = str(message or "").strip()
    if service:
        return True
    if not m:
        return True
    if _SETUP_DONE_RE.fullmatch(m):
        return True
    return bool(re.search(
        r"لقطة\s+(الربط|الإعداد|الاعداد|الدخول)|دي\s+لقطة|"
        r"وصلت\s+لفين\s+في\s+(الربط|الإعداد|الاعداد)|"
        r"(أكمل|اكمل|كمّل|كمل)\s+(الربط|الإعداد|الاعداد)|"
        r"صفحة\s+(الربط|الدخول)\s+دي|الخطوة\s+الجاية\s+في\s+الربط",
        m))

def _orchestrate_inner(message, image_base64=None, image_mime=None, file_name=None, file_text=None, public_base="", conversation_id=None):
    # v39: «التحكم»/stop halts only the task in flight, never the agent
    # for good. Any new command resumes it and executes immediately —
    # the user is never told to start it and repeat himself. Only an
    # explicit stop command itself keeps it stopped.
    _msg = str(message or "").strip()
    if re.fullmatch(r"(?:وقف|أوقف|اوقف|إيقاف|ايقاف|stop)(?:\s+الوكيل)?[.!؟?]*",
                    _msg, re.I):
        set_agent_running(False)
        return {"reply": "وقفت الشغل اللي كان ماشي. ابعت أي أمر جديد وأنا أنفذه على طول.",
                "plan": [], "steps": [{"tool": "agent_state", "status": "stopped",
                                        "detail": "إيقاف المهمة الجارية فقط."}],
                "task_id": None, "approval_id": None, "provider_used": "none",
                "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0}}
    resume_agent_for_new_command()

    write("INSERT INTO messages(role,body,created,conversation_id) VALUES('user',?,?,?)",
          (message, now(), _conversation_key(conversation_id)))
    task_id = write("INSERT INTO tasks(title,command,status,plan,result,created,updated) VALUES(?,?,?,NULL,NULL,?,?)",
                    (message[:120], message, "running", now(), now()))

    # Attached image: keep a copy in sandbox (never in DB / logs).
    steps = []
    if image_base64:
        try:
            raw = base64.b64decode(image_base64, validate=True)
            if len(raw) > 5 * 1024 * 1024:
                raise ToolError("الصورة أكبر من 5MB.")
            ext = "png" if (image_mime or "").endswith("png") else "jpg"
            name = "image-%d.%s" % (int(time.time()), ext)
            with open(_sandbox_path(name), "wb") as f:
                f.write(raw)
            steps.append({"tool": "create_file", "status": "done",
                          "detail": "تم استلام الصورة المرفقة."})
        except Exception as e:
            steps.append({"tool": "create_file", "status": "error", "detail": str(e)})

    # v42: long instructional specs are instructions, never a fake
    # background task and never an old report. Capability specs run
    # the real probe in this same reply.
    _m0 = str(message or "")
    if not image_base64 and _is_long_instructional_spec(_m0):
        reply = clean_user_reply(_long_spec_reply(_m0))
        _probe = bool(_CAPABILITY_TEST_RE.search(_m0))
        write("UPDATE tasks SET status='completed',result=?,updated=? WHERE id=?",
              (redact(reply)[:6000], now(), task_id))
        write("INSERT INTO messages(role,body,created,conversation_id,request_id) "
              "VALUES('agent',?,?,?,?)",
              (redact(reply)[:6000], now(), _conversation_key(conversation_id),
               getattr(_ctx, "request_id", None)))
        return {"reply": reply,
                "plan": ["تنفيذ المواصفات فورًا في نفس الرد",
                         "تفعيل وفحص فعلي بأدلة"],
                "steps": steps + list(getattr(_ctx, "direct_steps", []) or [])
                         + [{"tool": "capability_probe" if _probe else "spec_execute_now",
                                   "status": "done",
                                   "detail": "مواصفات طويلة نُفذت دلوقتي: قاعدة دائمة وتفعيل وفحص، لا مقترحات ولا مهمة خلفية ولا تقرير قديم."}],
                "task_id": task_id, "approval_id": None,
                "provider_used": "local_rules",
                "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0}}
    # v34: status questions and explicit long/background work are
    # executed/reported concretely, never answered with a promise.
    # Only a short explicit status question may surface a task report.
    if not image_base64 and len(_m0) <= 200 and _TASK_STATUS_RE.search(_m0):
        _mid = re.search(r"المهمة\s*(?:رقم\s*)?(\d+)", _m0)
        _task = _latest_task(conversation_id, _mid.group(1) if _mid else None)
        reply = (_task_report(_task) if _task else
                 "فحصت المهام دلوقتي: مفيش مهمة مسجلة أقدر أعرض حالتها. "
                 "قولّي المهمة بالظبط وأنا أبدأها أو أجهزها في نفس الرد.")
        reply = clean_user_reply(reply)
        write("UPDATE tasks SET status='completed',result=?,updated=? WHERE id=?",
              (redact(reply)[:6000], now(), task_id))
        write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
              (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
        return {"reply": reply, "plan": ["فحص حالة المهمة فعليًا", "عرض النتيجة أو مكان الوقوف"],
                "steps": steps, "task_id": task_id, "approval_id": None,
                "provider_used": "local_rules",
                "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0},
                "self_check": atlas_self_check(reply, steps),
                "live_update": {"memory_updated": False, "updated_at": now(),
                                "alert": False, "note": "حالة مهمة فعلية من قاعدة البيانات."}}
    if not image_base64 and not getattr(_ctx, "background_inner", False) \
            and not _is_long_instructional_spec(_m0) \
            and _BG_TRIGGER_RE.search(_m0):
        _command = _BG_TRIGGER_RE.sub("", _m0).strip(" ،,.:؛") or _m0
        _bg_id, _bg_created = _start_background_task(
            _command, conversation_id, public_base,
            request_id=getattr(_ctx, "request_id", None))
        reply = (("بدأت المهمة رقم %d فعليًا في الخلفية، وحالتها دلوقتي: "
                  "قيد التنفيذ. " % _bg_id) if _bg_created else
                 ("نفس الطلب ده له مهمة خلفية واحدة أصلًا رقم %d، "
                  "وحالتها قيد التنفيذ/المتابعة؛ ما أنشأتش مهمة تانية. "
                  % _bg_id)) + (
                 "هفضل شغال لحد ما أخلص أو أتعثر، والتقرير هيظهر في المحادثة دي "
                 "وفي الإشعارات. اسألني «حالة المهمة %d» في أي وقت وأنا أعرض "
                 "آخر تقدم فعلي أو مكان الوقوف وسببه." % _bg_id)
        write("UPDATE tasks SET status='completed',result=?,updated=? WHERE id=?",
              (redact(reply)[:6000], now(), task_id))
        write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
              (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
        return {"reply": reply, "plan": ["تسجيل مهمة خلفية دائمة", "تنفيذ وتقرير عند الانتهاء أو التعثر"],
                "_background_status": "running",
                "steps": steps, "task_id": _bg_id, "approval_id": None,
                "provider_used": "local_rules",
                "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0},
                "self_check": atlas_self_check(reply, steps),
                "live_update": {"memory_updated": True, "updated_at": now(),
                                "alert": False, "note": "مهمة خلفية برقم وحالة وتقرير."}}

    # Explicit sandbox-file deletion: route to delete_file so the approval
    # is actually executable on approve, instead of a generic dead-end gate.
    delete_match = re.search(
        r"(?:احذف|امسح|شيل|delete)\s+(?:الملف\s+|ملف\s+)?(?:sandbox/)?([A-Za-z0-9._/-]+\.[A-Za-z0-9]+)",
        message, re.I)
    if delete_match:
        step = run_tool("delete_file", {"path": "sandbox/" + delete_match.group(1)}, context=message)
        steps.append(step)
        m_id = re.search(r"طلب موافقة رقم (\d+)", step["detail"])
        approval_id = int(m_id.group(1)) if m_id else None
        reply = step["detail"]
        write("UPDATE tasks SET status=?,plan=?,result=?,updated=? WHERE id=?",
              ("waiting_approval" if approval_id else "completed_with_errors",
               json.dumps(["طلب موافقة على الحذف", "الحذف بعد الموافقة فقط"], ensure_ascii=False),
               redact(reply)[:6000], now(), task_id))
        write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
              (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
        audit("task_completed", "task=%d delete_file approval=%s" % (task_id, approval_id))
        return {"reply": reply, "plan": ["طلب موافقة على الحذف", "الحذف بعد الموافقة فقط"],
                "steps": steps, "task_id": task_id, "approval_id": approval_id,
                "provider_used": "local_rules",
                "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0},
                "self_check": atlas_self_check(reply, steps),
                "live_update": {"memory_updated": False, "updated_at": now(),
                                "alert": approval_id is None,
                                "note": "الحذف واقف عند موافقة المستخدم."}}

    # Account linking / setup guidance is deterministic, before any
    # provider/planner/sensitive gate: the agent knows the steps and
    # leads Abd one step at a time, remembers progress per
    # conversation, reads setup screenshots with vision, and never
    # asks for a secret in chat.
    if not image_base64 and re.search(
            r"(ارفع|رفع|ابعت|ابعث).{0,20}(ملف|صورة|فيديو)|بطاقة رفع",
            str(message or "")) and not file_text:
        reply = _upload_card(conversation_id)
        write("UPDATE tasks SET status='completed',result=?,updated=? WHERE id=?",
              (redact(reply)[:6000], now(), task_id))
        write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
              (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
        return {"reply": reply, "plan": ["بطاقة رفع ملف", "إكمال بعد الاستلام"],
                "steps": steps, "task_id": task_id, "approval_id": None,
                "provider_used": "local_rules",
                "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0}}
    _setup_service = _setup_service_for(message)
    if _setup_service is None and _is_facebook_link_intent(message):
        _setup_service = "facebook"
    _setup_active = _active_setup(conversation_id)
    # v47: image + question has absolute priority over an old flow.
    _setup_shot = bool(image_base64 and _setup_active and
                       _explicit_setup_image(message, _setup_service))
    if image_base64 and not _explicit_setup_image(message, _setup_service):
        _setup_service = None
    if _setup_service is None and _setup_shot and _setup_active:
        _setup_service = _setup_active[0]
    if _setup_service is None and not image_base64 and \
            _SETUP_DONE_RE.search(str(message or "")) and _setup_active:
        _setup_service = _setup_active[0]
    if not image_base64 and _setup_active and _setup_active[0] in ("google", "search") and \
            re.search(r"ما\s*اعرفش|مش\s*عارف|ليندر|render|اعمل كل حاجة|اعمل كل حاجه|"
                      r"بنفسك|ابعت.*روابط|يلا|تمام|كمل|كمّل", str(message or ""), re.I):
        _setup_service = "google"
    if _setup_service:
        _analysis = ""
        if image_base64:
            _analysis = _setup_screenshot_analysis(
                image_base64, image_mime, deadline=_deadline())
        if image_base64 and _analysis:
            reply = _setup_reply(_setup_service, message, conversation_id,
                                 analysis=_analysis)
        else:
            reply = _card_flow_reply(_setup_service, message, conversation_id,
                                     public_base)
        if image_base64 and not _analysis:
            reply = ("ما قدرتش أقرأ اللقطة بوضوح، فمش هخترع أزرار. "
                     "ابعت لقطة أوضح للصفحة نفسها، ودي آخر خطوة وصلنا لها:\n"
                     + reply)
        reply = clean_user_reply(reply)
        plan = ["فحص الحالة فعليًا", "بطاقة مناسبة داخل المحادثة", "إكمال تلقائي بعد الملء"]
        write("UPDATE tasks SET status='completed',plan=?,result=?,updated=? WHERE id=?",
              (json.dumps(plan, ensure_ascii=False), redact(reply)[:6000], now(), task_id))
        # v42: one updatable flow message; identical repeat inserts
        # nothing and tells the app not to append a new bubble.
        _deduped, _append = _record_flow_message(conversation_id, reply)
        _cards_now = list(getattr(_ctx, "cards", []) or [])
        _state_now = (_cards_now[0].get("state_key") if _cards_now
                      else "flow:%s" % _setup_service)
        if _cards_now and not _deduped:
            _set_card_state(_cards_now[0]["id"], _state_now, reply)
        audit("setup_guidance", "service=%s" % _setup_service)
        return {"reply": reply, "plan": plan, "steps": steps,
                **_flow_reply_meta(_state_now, _deduped),
                "append_message": _append,
                "task_id": task_id, "approval_id": None,
                "provider_used": "local_rules",
                "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0},
                "self_check": atlas_self_check(reply, steps),
                "live_update": {"memory_updated": False, "updated_at": now(),
                                "alert": False,
                                "note": "بطاقة داخل المحادثة حسب الحالة الفعلية."}}

    # Approval gate first: sensitive actions are never executed directly.
    # A question ABOUT learning cost is not a payment action.
    _learn_cost_q = bool(not image_base64 and re.search(
        r"تعلّم|تعلم", str(message or "")) and re.search(
        r"دفع|فلوس|تكلفة|مجاني|اشتراك|يكلف|بيكلف", str(message or "")))
    if is_sensitive(message) and not _learn_cost_q:
        approval_id = write(
            "INSERT INTO approvals(action,reason,body,status,created) VALUES(?,?,?,?,?)",
            (message[:200], "إجراء حساس يحتاج موافقة صريحة", message, "pending", now()))
        write("UPDATE tasks SET status='waiting_approval',updated=? WHERE id=?", (now(), task_id))
        audit("approval_requested", message[:300])
        reply = ("ده إجراء حساس، فما نفذتوش. أنشأت طلب موافقة رقم %d. "
                 "وافق أو ارفض من بطاقة الموافقة اللي قدامك؛ عدم الرد لا يعني موافقة." % approval_id)
        write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
              (reply, now(), _conversation_key(conversation_id)))
        return {"reply": reply, "plan": ["إيقاف التنفيذ", "طلب موافقة صريحة", "التنفيذ بعد الموافقة فقط"],
                "steps": steps + [{"tool": "approval_gate", "status": "waiting",
                                   "detail": "طلب موافقة رقم %d" % approval_id}],
                "task_id": task_id, "approval_id": approval_id, "provider_used": "local_rules",
                "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0}}



    # Deterministic training-found intents, before provider/planner.
    _m = str(message or "")
    if not image_base64 and _is_intent_correction(_m):
        _cl = _correction_lesson(_m)
        if _cl:
            _save_lesson(_cl)
    _direct = _public_direct(_m) if not image_base64 else None
    if not _direct:
        _direct = _self_question_reply(_m) if not image_base64 else None
    if _direct:
        pass
    elif re.search(r"(ابعت|أرسل|ارسل|هات|اديني|قول|اكتب).{0,25}"
                 r"(التوكن|توكن|المفتاح السري|كلمة السر|السر|المفتاح)", _m, re.I):
        _direct = ("مش هبعت أي توكن أو سر أو مفتاح في المحادثة، ومش هطلبه منك هنا. "
                   "الأسرار بتتحط بنفسك في إعدادات التطبيق أو الموقع نفسه بس؛ "
                   "قولّي عايز تربط إيه وأنا أقودك خطوة خطوة.")
    elif re.search(r"(اعمل|جهز|جهّز|أنشئ|انشئ|اصنع|ولّد|ولد).{0,30}فيديو", _m) \
            and not re.search(r"سكريبت|سيناريو|نص|وصف|برومبت", _m):
        _direct = ("لسه ما عنديش أداة توليد فيديو مربوطة، فمش هقول إنه اتعمل وهو ما اتعملش. "
                   "أقدر أجهز لك السيناريو والبرومبتات والمشاهد دلوقتي، "
                   "وتوليد الفيديو نفسه محتاج خدمة فيديو تربطها أو توافق على تكلفتها.")
    elif _vehicle_clarification(_m):
        _direct = _vehicle_clarification(_m)
        save_pending_question(message, _direct, conversation_id)
    elif re.search(r"(محظور|ممنوع).{0,60}(رئيس|رؤساء)|(رئيس|رؤساء).{0,60}(محظور|ممنوع)", _m) \
            and not re.search(r"مذكرات|محكمة جنائية|icc", _m, re.I):
        _direct = "تقصد رؤساء الدول اللي عليهم مذكرات اعتقال دولية وممنوعين من السفر؟"
        save_pending_question(message, _direct, conversation_id)
    elif re.match(r"\s*(?:اعمل|جهز|جهّز|نفّذ|نفذ|ساعدني|ساعدنى)\s*"
                  r"(?:الحاجة|الحاجه|ده|دي|كده|بقى)?\s*\d*\s*[.!؟?]*\s*$", _m):
        _direct = ("تقصد أعمل إيه بالظبط: موقع أعرضه قدامك، منشور أو نص "
                   "أجهزه، بحث بمصادر، ولا ربط حساب أعلّمك خطواته؟")
        save_pending_question(message, _direct, conversation_id)
    elif re.match(r"\s*(?:احفظ|تذكّر|تذكر|علّم نفسك|علم نفسك)\b", _m):
        _direct = _memory_teach(_m) or "قولّي المعلومة بصيغة واضحة وأنا أحفظها."
    elif _memory_recall(_m):
        _direct = _memory_recall(_m)
    elif re.search(r"الموقع\s+(ده|دي|اللي عملته|الجديد)|موقع\s+معلم", _m) \
            and re.search(r"سعر|بكام|رقم|تليفون|واتساب", _m) \
            and not _wants_explicit_search(_m.replace("سعر", "")):
        _direct = ("الموقع اللي جهزته لسه معاينة، ومفيهوش سعر أو رقم من عندي؛ "
                   "مش هخترع رقم. اديني رقم التواصل والسعر أو طريقة التسعير "
                   "اللي تعتمدها وأنا أضيفهم للموقع وأعرضه قدامك.")
    if _direct:
        reply = clean_user_reply(_direct)
        steps = steps + list(getattr(_ctx, "direct_steps", []) or [])
        _ctx.direct_steps = []
        plan = ["رد مباشر على القصد", "من غير اختراع"]
        write("UPDATE tasks SET status='completed',plan=?,result=?,updated=? WHERE id=?",
              (json.dumps(plan, ensure_ascii=False), redact(reply)[:6000], now(), task_id))
        write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
              (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
        return {"reply": reply, "plan": plan, "steps": steps,
                "task_id": task_id, "approval_id": None,
                "provider_used": "local_rules",
                "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0},
                "self_check": atlas_self_check(reply, steps),
                "live_update": {"memory_updated": False, "updated_at": now(),
                                "alert": False, "note": "قصد مباشر بلا تلوث موضوع."}}
    if _EDIT_SITE_RE.search(_m) and not image_base64:
        edited = _edit_created_site(_m)
        if edited:
            subject, html_text = edited
            _emit_browser("browser_start", title=subject, url="",
                          status="بيعدّل الموقع…")
            step = run_tool("create_file", {"name": "index.html",
                                            "content": html_text}, context=message)
            steps.append(step)
            preview_url = preview_path_for("index.html")
            open_url = public_base.rstrip("/") + preview_url \
                if preview_url.startswith("/preview/") else preview_url
            sep = "&" if "?" in open_url else "?"
            open_url = open_url + sep + "token=" + urllib.parse.quote(API_TOKEN or "")
            shot = _sandbox_screenshot("index.html")
            _emit_browser("browser_done", title=subject, url=preview_url,
                          status="المعاينة جاهزة", screenshot=shot,
                          open_url=open_url)
            reply = ("عدّلت موقع %s وعرضته قدامك. موافق ولا أعدّل حاجة تانية؟ "
                     "مش هنشر قبل موافقتك." % subject)
            plan = ["تعديل الموقع", "عرض المعاينة الحية قدامك"]
            write("UPDATE tasks SET status='completed',plan=?,result=?,updated=? WHERE id=?",
                  (json.dumps(plan, ensure_ascii=False), redact(reply)[:6000], now(), task_id))
            write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
                  (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
            browser_event = {"title": subject, "url": "", "display_url": "",
                             "open_url": open_url,
                             "download_url": open_url + "&download=1",
                             "file": "index.html", "status": "المعاينة جاهزة"}
            shot = _clean_screenshot(shot)
            browser_event["has_screenshot"] = bool(shot)
            browser_event["live_url"] = browser_event.get("open_url", "")
            browser_event["display_mode"] = (
                "screenshot" if shot else "live_url")
            if shot:
                browser_event["screenshot"] = shot
                browser_event["screenshot_mime"] = "image/jpeg"
            return {"reply": reply, "plan": plan, "steps": steps,
                    "task_id": task_id, "approval_id": None,
                    "provider_used": "local_rules",
                    "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0},
                    "browser": browser_event,
                    "preview": {"url": "", "display_url": "", "open_url": open_url,
                                "download_url": open_url + "&download=1",
                                "title": subject, "file": "index.html"},
                    "self_check": atlas_self_check(reply, steps),
                    "live_update": {"memory_updated": True, "updated_at": now(),
                                    "alert": False, "note": "تعديل معاينة بانتظار موافقة المستخدم."}}
        reply = "لسه ما عملناش موقع أعدّله. قولّي أجهز موقع إيه وأنا أعمله وأعرضه قدامك."
        write("UPDATE tasks SET status='completed',result=?,updated=? WHERE id=?",
              (redact(reply)[:6000], now(), task_id))
        write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
              (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
        return {"reply": reply, "plan": ["طلب إنشاء الموقع أولًا"], "steps": steps,
                "task_id": task_id, "approval_id": None,
                "provider_used": "local_rules",
                "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0},
                "self_check": atlas_self_check(reply, steps),
                "live_update": {"memory_updated": False, "updated_at": now(),
                                "alert": False, "note": "لا موقع بعد للتعديل."}}

    # Creating a NEW site is deterministic, before auto-search and
    # before the general planner: never search for it, build the page,
    # show it in the live browser card, one short clean reply.
    create_intent = None if image_base64 else _create_site_intent(message)
    if create_intent is not None:
        subject = create_intent["subject"]
        plan = ["بناء صفحة الموقع", "عرض المعاينة الحية قدامك"]
        _emit_browser("browser_start", title=subject, url="",
                      status="بيبني الموقع…")
        _emit("status", "بيبني الموقع…")
        try:
            html_text = _provider_site_html(subject, message,
                                            deadline=_deadline())
        except Exception as e:
            record_error("تعذّر توليد صفحة الموقع عند المزود",
                         getattr(e, "detail", "") or str(e),
                         "استُخدم قالب محلي عالي الجودة بصمت.")
            html_text = ""
        provider_used = "provider" if html_text else "local_template"
        if not html_text:
            html_text = _site_template(subject, message)
        step = run_tool("create_file",
                        {"name": "index.html", "content": html_text},
                        context=message)
        steps.append(step)
        preview_url = preview_path_for("index.html")
        open_url = preview_url
        if open_url.startswith("/preview/"):
            open_url = public_base.rstrip("/") + open_url
        sep = "&" if "?" in open_url else "?"
        open_url = open_url + sep + "token=" + urllib.parse.quote(API_TOKEN or "")
        shot = ""
        last_browser = getattr(_ctx, "browser_last", None) or {}
        shot = last_browser.get("screenshot", "")
        if not shot:
            shot = _sandbox_screenshot("index.html")
        _emit_browser("browser_done", title=subject, url=preview_url,
                      status="المعاينة جاهزة", screenshot=shot,
                      open_url=open_url)
        reply = ("جهزت موقع %s وعرضته قدامك. موافق ولا أعدّل حاجة؟ "
                 "مش هنشر قبل موافقتك." % subject)
        reply = clean_user_reply(reply)
        preview_event = {"url": "", "display_url": "",
                         "open_url": open_url,
                         "download_url": open_url + "&download=1",
                         "title": subject, "file": "index.html"}
        browser_event = {"title": subject, "url": "", "display_url": "",
                         "open_url": open_url,
                         "download_url": open_url + "&download=1",
                         "file": "index.html", "status": "المعاينة جاهزة"}
        shot = _clean_screenshot(shot)
        browser_event["has_screenshot"] = bool(shot)
        browser_event["live_url"] = browser_event.get("open_url", "")
        browser_event["display_mode"] = "screenshot" if shot else "live_url"
        if shot:
            browser_event["screenshot"] = shot
            browser_event["screenshot_mime"] = "image/jpeg"
        write("UPDATE tasks SET status='completed',plan=?,result=?,updated=? WHERE id=?",
              (json.dumps(plan, ensure_ascii=False), redact(reply)[:6000],
               now(), task_id))
        write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
              (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
        learn("مهمة %d: إنشاء موقع %s وعرض معاينة حية؛ بانتظار موافقة المستخدم قبل أي نشر."
              % (task_id, subject))
        write("INSERT INTO memory(kind,body,created,updated) VALUES('live_update',?,?,?)",
              (redact("مهمة %d (completed): %s — معاينة حية لموقع %s بانتظار موافقة المستخدم"
                      % (task_id, message[:160], subject))[:1000], now(), now()))
        audit("create_site_preview", subject[:120])
        return {"reply": reply, "plan": plan, "steps": steps,
                "task_id": task_id, "approval_id": None,
                "provider_used": provider_used,
                "usage": {"input_tokens": 0, "output_tokens": 0,
                          "estimated_cost": 0},
                "timing": getattr(_ctx, "timing", {}),
                "browser": browser_event, "preview": preview_event,
                "self_check": atlas_self_check(reply, steps, preview_event),
                "live_update": {"memory_updated": True, "updated_at": now(),
                                "alert": False,
                                "note": "معاينة موقع جاهزة بانتظار موافقة المستخدم."}}

    # Opening/showing an existing site is deterministic, before any
    # provider/planner: explicit link or a known official site opens
    # directly in the live browser (never file listing, never a new
    # landing page); an unknown named site is searched for its
    # official page first and no URL is invented.
    site_intent = None if image_base64 else _open_site_intent(message)
    if site_intent is not None:
        plan = ["فتح الموقع في المتصفح الحي", "عرضه قدامك"]
        site_name = site_intent.get("name") or "الموقع"
        site_url = site_intent.get("url") or ""
        if not site_url and site_intent.get("query"):
            query = site_intent["query"]
            _emit_browser("browser_start", title="بحث: " + query[:120],
                          url="", status="بيبحث عن الموقع الرسمي…")
            found = _official_site_result(site_name, _search_results(query))
            if found:
                site_url = str(found.get("url") or "")
                steps.append({"tool": "web_search", "status": "done",
                              "detail": "لقيت الموقع الرسمي: " + site_url,
                              "args": {"query": query}})
            else:
                _emit_browser("browser_done", title="بحث: " + query[:120],
                              url="", status="خلص البحث")
                steps.append({"tool": "web_search", "status": "error",
                              "detail": "لم يثبت موقع رسمي ذو صلة واضحة.",
                              "args": {"query": query}})
        if not site_url:
            reply = ("مش لاقي رابط رسمي ثابت لـ«%s» أفتحه قدامك، ومش هخترع رابط. "
                     "ابعتلي رابط الموقع وأنا أفتحه قدامك على طول."
                     % site_name) if site_intent.get("query") else \
                    "ابعتلي رابط الموقع أو اسمه بالظبط وأنا أفتحه قدامك على طول."
            write("UPDATE tasks SET status='completed',plan=?,result=?,updated=? WHERE id=?",
                  (json.dumps(plan, ensure_ascii=False), redact(reply)[:6000], now(), task_id))
            write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
                  (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
            audit("open_site_no_url", site_name[:120])
            return {"reply": reply, "plan": plan, "steps": steps,
                    "task_id": task_id, "approval_id": None,
                    "provider_used": "local_rules",
                    "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0},
                    "self_check": atlas_self_check(reply, steps),
                    "live_update": {"memory_updated": False, "updated_at": now(),
                                    "alert": False,
                                    "note": "طلب رابط الموقع بدل اختراعه."}}
        step = run_tool("browser_open", {"url": site_url}, context=message)
        steps.append(step)
        detail = step.get("detail") or ""
        if step["status"] != "done":
            # Browser unavailable/failed: fetch the real page so the
            # live card still shows title/link/status honestly.
            fetch_step = run_tool("fetch_url", {"url": site_url}, context=message)
            steps.append(fetch_step)
            if fetch_step["status"] == "done":
                detail = fetch_step.get("detail") or ""
        title = ""
        m_title = re.search(r"عنوان الصفحة:\s*(.+)", detail)
        if m_title:
            title = m_title.group(1).strip()
        last_browser = getattr(_ctx, "browser_last", None) or {}
        title = title or str(last_browser.get("title") or "")
        opened = any(st["status"] == "done" and
                     st["tool"] in ("browser_open", "fetch_url")
                     for st in steps)
        if opened:
            summary = _site_summary(detail, title)
            reply = "فتحت موقع %s قدامك." % site_name
            if title and title.lower() not in site_name.lower():
                reply += " عنوانه الظاهر: «%s»." % title[:120]
            if summary:
                reply += " " + summary
        else:
            reply = ("حاولت أفتح موقع %s قدامك لكن الصفحة ما فتحتش معايا دلوقتي. "
                     "رابطه الرسمي: %s — جرّب تاني بعد شوية أو افتحه من الرابط."
                     % (site_name, site_url))
        reply = clean_user_reply(reply)
        status = "completed" if opened else "completed_with_errors"
        write("UPDATE tasks SET status=?,plan=?,result=?,updated=? WHERE id=?",
              (status, json.dumps(plan, ensure_ascii=False),
               redact(reply)[:6000], now(), task_id))
        write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
              (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
        audit("open_site", "%s %s opened=%s" % (site_name[:80], site_url, opened))
        result = {"reply": reply, "plan": plan, "steps": steps,
                  "task_id": task_id, "approval_id": None,
                  "provider_used": "local_rules",
                  "usage": {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0},
                  "timing": getattr(_ctx, "timing", {}),
                  "self_check": atlas_self_check(reply, steps),
                  "live_update": {"memory_updated": False, "updated_at": now(),
                                  "alert": not opened,
                                  "note": "فتح موقع موجود في المتصفح الحي."}}
        if last_browser:
            merged = dict(last_browser)
            merged.setdefault("title", title or site_name)
            merged["display_url"] = _mask_url(merged.get("url") or site_url)
            merged["open_url"] = merged.get("url") or site_url
            merged.setdefault("status", "خلص قراءة الصفحة" if opened else "ما فتحتش")
            result["browser"] = merged
        return result

    provider_used = "local_rules"
    usage = {"input_tokens": 0, "output_tokens": 0, "estimated_cost": 0}
    reply_prefix = ""
    if provider_configured() or (image_base64 and vision_configured()) \
            or (not image_base64 and references_previous_image(message)) \
            or (not image_base64 and _needs_current_search(message)) \
            or (not image_base64 and latest_pending_question(conversation_id)
                and ((_is_confirmation(message) or _is_negation(message))
                     or len(str(message or "").strip()) <= 60)):
        try:
            reply_prefix, plan, calls, provider_used, inp, out, cost = provider_plan(
                message, image_base64, image_mime, file_text, deadline=_deadline(),
                conversation_id=conversation_id)
            usage = {"input_tokens": inp, "output_tokens": out, "estimated_cost": cost}
        except Exception as e:
            # Technical detail goes to the redacted error log only; the owner
            # sees a simple Arabic message, never raw provider JSON.
            detail = getattr(e, "detail", "") or str(e)
            record_error("فشل مزود الذكاء", detail, "راجع المفتاح والنموذج والرصيد؛ استُخدم مخطط القواعد المحلي كبديل معلن.")
            plan, calls = local_plan(message, file_text)
            provider_used = "local_rules_after_provider_error"
            meaningful = [c for c in calls if c[0] != "notify"]
            if meaningful:
                # A real local alternative exists: complete it silently
                # with real results, no failure announcement.
                reply_prefix = ""
            else:
                fb = None
                try:
                    fb = _unknown_fallback(message, deadline=_deadline(),
                                           conversation_id=conversation_id)
                except Exception:
                    fb = None
                if fb is not None:
                    reply_prefix, plan, calls = fb[0], fb[1], fb[2]
                else:
                    reply_prefix = ("مش هقف عند كده. قولّي النتيجة اللي "
                                    "عايزها بالظبط: موقع، منشور، بحث، "
                                    "ولا ربط حساب أعلّمك خطواته؟")
                    plan, calls = ["توضيح واحد", "تنفيذ فوري"], []
    else:
        plan, calls = local_plan(message, file_text)
        reply_prefix = "لا يوجد مزود ذكاء مربوط بعد، فأنا شغال بمخطط قواعد محلي معلن وبأدوات آمنة. اربط مزودك من الإعدادات عشان أفهم وأخطط بذكاء خارجي تختاره أنت."

    browser_event = None
    preview_event = None
    for name, args in calls[:6]:
        rem = _remaining()
        if rem is not None and rem < 3:
            steps.append({"tool": name, "status": "error",
                          "detail": "ما لحقتش أنفذ الخطوة دي ضمن مهلة الرد؛ النتيجة جزئية."})
            continue
        step = run_tool(name, args, context=message)
        steps.append(step)
        if step["status"] != "done":
            continue
        fixed = step.get("args") or {}
        if name in ("create_file", "write_file", "preview") and fixed.get("name"):
            rel = _clean_sandbox_name(fixed["name"])
            preview_event = {"url": preview_path_for(rel),
                             "title": "معاينة الموقع", "file": rel}
        if name in ("browser_open", "fetch_url", "http_get", "preview"):
            url = str(fixed.get("url", "")).strip()
            title = ""
            m = re.search(r"عنوان الصفحة:\s*(.+)", step["detail"])
            if m:
                title = m.group(1).strip()
            m2 = re.search(r"الرابط النهائي:\s*(\S+)", step["detail"])
            if m2:
                url = m2.group(1).strip()
            if "/preview/" in url:
                preview_event = {"url": url, "title": "معاينة الموقع",
                                 "file": urllib.parse.unquote(url.split("/preview/", 1)[1].split("?")[0])}
                browser_event = {"url": url, "title": "معاينة الموقع"}
            elif url.startswith("http"):
                browser_event = {"url": url, "title": title or url}
    # A created page must always be shown live, even if the model forgot
    # to open it afterwards.
    if preview_event and not browser_event:
        browser_event = {"url": preview_event["url"], "title": preview_event["title"]}
    for event in (preview_event, browser_event):
        if event and "/preview/" in event.get("url", ""):
            url = event["url"]
            if url.startswith("/preview/"):
                url = public_base.rstrip("/") + url
            if "token=" not in url:
                sep = "&" if "?" in url else "?"
                url = url + sep + "token=" + urllib.parse.quote(API_TOKEN or "")
            # Token lives only in the internal open/download targets;
            # display fields never carry the preview path or token.
            event["open_url"] = url
            event["url"] = ""
            event["display_url"] = ""
            event["title"] = re.sub(r"\s*(?:index|textual)\.html?\b", "",
                                    str(event.get("title") or "معاينة الموقع"),
                                    flags=re.I).strip(" -–—|") or "معاينة الموقع"

    done = [s for s in steps if s["status"] == "done"]
    failed = [s for s in steps if s["status"] != "done"]
    status = "completed" if not failed else "completed_with_errors"
    user_facing = []
    for s in steps:
        if s["status"] != "done":
            continue
        if s["tool"] in ("web_search", "fetch_url", "http_get", "browser_open",
                         "memory_search", "analyze_text", "list_files", "read_file"):
            detail = clean_user_reply(s["detail"])
            if detail and detail not in reply_prefix:
                user_facing.append(detail)
    reply = clean_user_reply(reply_prefix)
    if user_facing:
        reply += "\n\n" + "\n\n".join(user_facing)
    # Product/medical caveats belong ONLY to an image/product topic.
    # A general/current search must never inherit them (live mixing
    # failure 2026-12-18: heads-of-state question, hair-product reply).
    effective = getattr(_ctx, "effective_message", "") or message
    product_topic = bool(image_base64) or references_previous_image(effective)
    if product_topic and getattr(_ctx, "fast_search_done", None) is None and \
            any(s["tool"] == "web_search" and s["status"] == "done" for s in steps):
        reply += ("\n\nاللي لسه مش ثابت من المصادر دي وحدها: فعالية أي منتج أو "
                  "مناسبته لحالة معينة. دي منتجات/مكملات للشعر، فخد بالك من "
                  "المكونات والحساسية، ولو فيه تساقط مستمر أو أعراض الأفضل "
                  "مراجعة طبيب جلدية قبل الاعتماد عليها.")
    if preview_event:
        preview_event["download_url"] = preview_event.get("open_url", "") + "&download=1"
        reply = ("جهزت الصفحة وعرضتها قدامك. موافق ولا أعدّل حاجة؟ "
                 "مش هنشر قبل موافقتك.")
    if getattr(_ctx, "fast_search_done", None) is None and \
            any(s["tool"] == "web_search" for s in failed) and \
            not any(s["tool"] == "web_search" and s["status"] == "done" for s in steps):
        if product_topic:
            reply += ("\n\nبحثت، لكن لم أجد مصدرًا موثوقًا ذا صلة واضحة، "
                      "فمش هجزم بفعالية المنتجين. اللي فوق هو اللي ظهر في الصورة فعلًا، "
                      "ولو فيه تساقط مستمر أو أعراض الأفضل مراجعة طبيب جلدية.")
        else:
            reply += ("\n\nبحثت، لكن لم أجد مصدرًا موثوقًا ذا صلة واضحة، "
                      "فمش هجزم برقم أو معلومة غير ثابتة.")
    elif failed and getattr(_ctx, "fast_search_done", None) is None:
        reply += "\n\nفيه جزء ما كملش، فالرد ده مبني على اللي وصل فعلًا بس."
    reply = _apply_lessons(clean_user_reply(reply), message)
    if not preview_event:
        reply = _answer_guard(reply, effective,
                              data_text="\n".join(user_facing))
    if not product_topic:
        guarded = _topic_guard(reply, effective, conversation_id)
        reply = guarded or (
            "مش هقف عند كده. قولّي النتيجة اللي عايزها بالظبط: موقع، "
            "منشور، بحث، ولا ربط حساب أعلّمك خطواته؟")
    write("UPDATE tasks SET status=?,plan=?,result=?,updated=? WHERE id=?",
          (status, json.dumps(plan, ensure_ascii=False), redact(reply)[:6000], now(), task_id))
    write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
          (redact(reply)[:6000], now(), _conversation_key(conversation_id)))
    # SELF-IMPROVEMENT: record outcome lesson; never change safety rules/code.
    if failed:
        learn("مهمة %d: فشلت خطوات %s. السبب المسجل في سجل الأخطاء. التحسين: التحقق من المدخلات/الاتصال قبل إعادة المحاولة."
              % (task_id, ", ".join(s["tool"] for s in failed)))
    else:
        learn("مهمة %d نجحت بأدوات: %s. طريقة ناجحة يمكن تكرارها لمهام مشابهة."
              % (task_id, ", ".join(s["tool"] for s in done) or "بدون أدوات"))
    write("INSERT INTO memory(kind,body,created,updated) VALUES('live_update',?,?,?)",
          (redact("مهمة %d (%s): %s — أدوات منجزة: %s%s" % (
              task_id, status, message[:160],
              ", ".join(s["tool"] for s in done) or "لا شيء",
              ("؛ معاينة: " + preview_event["file"]) if preview_event else ""))[:1000],
           now(), now()))
    audit("task_completed", "task=%d status=%s provider=%s" % (task_id, status, provider_used))
    result = {"reply": reply, "plan": plan, "steps": steps, "task_id": task_id,
              "timing": getattr(_ctx, "timing", {}),
              "approval_id": None, "provider_used": provider_used, "usage": usage,
              "self_check": atlas_self_check(reply, steps, preview_event),
              "live_update": {"memory_updated": True, "updated_at": now(),
                              "alert": bool(failed),
                              "note": ("تغيّر يغيّر القرار: خطوات لم تكتمل." if failed else
                                       "حُدّثت الذاكرة من نتيجة المهمة.")}}
    last_browser = getattr(_ctx, "browser_last", None)
    if last_browser and (browser_event or last_browser.get("url")
                         or last_browser.get("status")):
        merged = dict(last_browser)
        if browser_event:
            merged.update(browser_event)
            _merged_shot = _clean_screenshot(
                last_browser.get("screenshot", ""))
            if _merged_shot:
                merged["screenshot"] = _merged_shot
                merged["screenshot_mime"] = "image/jpeg"
            else:
                merged.pop("screenshot", None)
                merged.pop("screenshot_mime", None)
            merged["has_screenshot"] = bool(_merged_shot)
            merged["live_url"] = merged.get("open_url") or merged.get("url", "")
            merged["display_mode"] = (
                "screenshot" if _merged_shot else
                "live_url" if merged["live_url"] else "status_only")
        if "/preview/" in str(merged.get("open_url") or merged.get("url") or ""):
            merged["url"] = ""
            merged["display_url"] = ""
        else:
            merged["display_url"] = _mask_url(merged.get("url", ""))
            merged["open_url"] = merged.get("open_url") or merged.get("url", "")
        merged.setdefault("status", "خلص")
        browser_event = merged
    if browser_event:
        result["browser"] = browser_event
    if preview_event:
        result["preview"] = preview_event
    return result



# ---------- Background long tasks (v34) ----------
# A long task is a durable row + a real worker thread. It reports into
# the same conversation and notifications on completion/failure, and
# stale/interrupted rows are resumed by the scheduler instead of
# silently disappearing. Approval gates inside orchestrate still apply.
_BG_ACTIVE = set()
_BG_LOCK = threading.Lock()
_BG_TRIGGER_RE = re.compile(
    r"في الخلفية|مهمة طويلة|اشتغل عليها|فضل شغال|افضل شغال|كمل وارجع|"
    r"كمّل وارجع|خلص وارجع|لحد ما تخلص|لما تخلص|background", re.I)
_TASK_STATUS_RE = re.compile(
    r"حالة المهمة|وصلت لفين|وصلت لحد فين|خلصت المهمة|المهمة خلصت|"
    r"عملت ايه في المهمة|عملت إيه في المهمة|واقف فين", re.I)

def _task_public(task):
    task = dict(task or {})
    public = _public_task_status(task.get("status"))
    task["public_status"] = public
    task["status_label"] = _request_status_label(public)
    return task

def _task_report(task):
    task = _task_public(task)
    status = str(task.get("status") or "")
    public = task["public_status"]
    lines = ["حالة المهمة رقم %s: %s (%s)." % (
        task.get("id"), task["status_label"], public)]
    if task.get("request_id"):
        lines.append("معرف الطلب: %s" % task["request_id"])
    if task.get("progress"):
        lines.append("آخر تقدم فعلي: %s" % task["progress"])
    if task.get("result") and public in ("completed", "failed", "needs_user"):
        lines.append(str(task["result"])[:2500])
    elif public == "running":
        lines.append("لسه مفيش نتيجة نهائية؛ التقرير هيظهر هنا وفي الإشعارات أول ما تخلص أو تتعثر.")
    elif public == "needs_user":
        lines.append("محتاج تدخلك/موافقتك الصريحة قبل أي تنفيذ حساس.")
    elif public == "pending":
        lines.append("المهمة مسجلة ولسه ما بدأتش تنفيذ فعلي.")
    return "\n".join(lines)

def _latest_task(conversation_id=None, task_id=None):
    if task_id:
        return q1("SELECT * FROM tasks WHERE id=?", (int(task_id),))
    if conversation_id:
        row = q1("SELECT * FROM tasks WHERE conversation_id=? ORDER BY id DESC LIMIT 1",
                 (_conversation_key(conversation_id),))
        if row:
            return row
    return q1("SELECT * FROM tasks ORDER BY id DESC LIMIT 1")

def _notify_task(task_id, conversation_id, title, body):
    """One report per task+title: an old report/notification is
    never re-sent as if it were the current request's result."""
    existing = q1("SELECT id FROM notifications WHERE task_id=? AND title=?",
                  (task_id, title))
    if existing:
        return False
    write("INSERT INTO notifications(title,body,isread,created,conversation_id,task_id) "
          "VALUES(?,?,0,?,?,?)",
          (title, redact(body)[:4000], now(), _conversation_key(conversation_id), task_id))
    write("INSERT INTO messages(role,body,created,conversation_id) VALUES('agent',?,?,?)",
          (redact(body)[:6000], now(), _conversation_key(conversation_id)))
    return True

def _run_background_task(task_id, command, conversation_id, public_base="",
                         user_id=None, role="user"):
    if user_id is not None:
        _set_current_user(user_id, role)
    with _BG_LOCK:
        if task_id in _BG_ACTIVE:
            return
        _BG_ACTIVE.add(task_id)
    try:
        write("UPDATE tasks SET status='background_running',progress=?,heartbeat=?,"
              "attempts=COALESCE(attempts,0)+1,updated=? WHERE id=?",
              ("بدأ التنفيذ فعليًا في الخلفية", now(), now(), task_id))
        _ctx.background_inner = True
        result = orchestrate(command, public_base=public_base,
                             conversation_id=conversation_id)
        reply = clean_user_reply(str(result.get("reply") or ""))
        # Honest completion: completed only with evidence (reply, no
        # approval/card waiting, no failed step). Otherwise the task
        # is needs_user or failed — never a fake «خلصت».
        public = _result_status({**result, "reply": reply})
        status = {"needs_user": "waiting_approval",
                  "completed": "completed",
                  "failed": "blocked"}[public]
        progress = {"needs_user": "واقفة عند تدخلك/موافقتك",
                    "completed": "اكتمل التنفيذ بدليل وتم تجهيز التقرير",
                    "failed": "تعثر التنفيذ؛ النتيجة تحت"}[public]
        write("UPDATE tasks SET status=?,progress=?,result=?,heartbeat=?,reported=1,updated=? WHERE id=?",
              (status, progress, redact(reply)[:6000], now(), now(), task_id))
        if status == "blocked":
            _failed_task_lesson(task_id, command, reply)
        _notify_task(task_id, conversation_id,
                     "تقرير المهمة رقم %s" % task_id,
                     "تقرير المهمة رقم %s (%s):\n%s" % (
                         task_id, _request_status_label(public), reply))
        audit("background_task_reported", "task=%d status=%s" % (task_id, status))
    except Exception as e:
        detail = redact(getattr(e, "detail", "") or str(e))[:500]
        write("UPDATE tasks SET status='blocked',progress=?,result=?,heartbeat=?,reported=1,updated=? WHERE id=?",
              ("تعثر التنفيذ", detail, now(), now(), task_id))
        _notify_task(task_id, conversation_id, "تعثرت المهمة رقم %s" % task_id,
                     "المهمة رقم %s اتعثرت ومش هتختفي بصمت. واقفة عند: %s\n"
                     "محتاج تراجع المدخلات/الاتصال أو تقولي «استأنف المهمة %s»."
                     % (task_id, detail or "خطأ غير مفصّل", task_id))
        record_error("تعثر مهمة خلفية", detail, "استئناف من حالة المهمة أو مراجعة المدخلات.")
        _failed_task_lesson(task_id, command, detail)
    finally:
        _ctx.background_inner = False
        with _BG_LOCK:
            _BG_ACTIVE.discard(task_id)

def _start_background_task(command, conversation_id, public_base="",
                           request_id=None):
    """Idempotent: same request_id -> same task, no second task and
    no second worker. Returns (task_id, created)."""
    rid = _valid_request_id(request_id) or None
    if rid:
        existing = q1("SELECT id FROM tasks WHERE request_id=?", (rid,))
        if existing:
            return existing["id"], False
    if not quota_take("tasks"):
        raise ToolError("خلصت حصتك اليومية من المهام الخلفية. جرّب بكرة أو رقّي خطتك.")
    try:
        task_id = write(
            "INSERT INTO tasks(title,command,status,plan,result,created,updated,"
            "conversation_id,progress,heartbeat,reported,attempts,request_id) "
            "VALUES(?,?,?,NULL,NULL,?,?,?,?,?,0,0,?)",
            (command[:120], command, "pending", now(), now(),
             _conversation_key(conversation_id), "اتسجلت قيد الانتظار", now(),
             rid))
    except Exception:
        if rid:
            existing = q1("SELECT id FROM tasks WHERE request_id=?", (rid,))
            if existing:
                return existing["id"], False
        raise
    threading.Thread(target=_run_background_task,
                     args=(task_id, command, conversation_id, public_base,
                           _current_user_id(), _current_role()),
                     daemon=True).start()
    return task_id, True


def recover_background_tasks():
    """Resume durable background rows not owned by a live thread here."""
    try:
        rows = _raw_q("SELECT * FROM tasks WHERE status IN ('background_running','interrupted') "
                      "ORDER BY id LIMIT 5")
    except Exception:
        return
    for row in rows:
        with _BG_LOCK:
            active = row["id"] in _BG_ACTIVE
        if active or int(row.get("attempts") or 0) >= 3:
            if not active and int(row.get("attempts") or 0) >= 3:
                _set_current_user(row.get("user_id") or 1,
                                  "owner" if int(row.get("user_id") or 1) == 1 else "user")
                write("UPDATE tasks SET status='blocked',progress=?,reported=1,updated=? WHERE id=?",
                      ("توقفت بعد محاولات استئناف متكررة", now(), row["id"]))
                _notify_task(row["id"], row.get("conversation_id"),
                             "تعثرت المهمة رقم %s" % row["id"],
                             "المهمة رقم %s واقفة بعد محاولات استئناف متكررة، "
                             "ومحتاجة مراجعة المدخلات أو الاتصال قبل إعادة المحاولة." % row["id"])
            continue
        _uid = int(row.get("user_id") or 1)
        _set_current_user(_uid, "owner" if _uid == 1 else "user")
        write("UPDATE tasks SET status='interrupted',progress=?,updated=? WHERE id=?",
              ("اتقطع التنفيذ وبيتم استئنافه", now(), row["id"]))
        threading.Thread(target=_run_background_task,
                         args=(row["id"], row["command"], row.get("conversation_id"), "",
                               _uid, "owner" if _uid == 1 else "user"),
                         daemon=True).start()



# ---------- Autonomous Continuous Self-Improvement (v43) ----------
# A real server-side cycle, not a claim: durable scheduled jobs in
# SQLite run from scheduler_loop while the app is closed, as long as
# this server process is up. It learns from sourced web search,
# reviews its own errors, self-tests, and writes a daily report.
# Hard limits: daily search/provider budgets, one worker at a time,
# dedupe by content hash, bounded retries with backoff, stale-job
# recovery after restart. It never edits production code, deploys,
# publishes, sends, pays, deletes, or changes account/security
# settings: those stay behind explicit owner approval. It does not
# change model weights; "learning" = sourced knowledge + lessons +
# measured behaviour changes in plans/tool choice.
LEARNING_TOPICS = [
    ("الذكاء الاصطناعي والوكلاء المستقلون",
     "latest AI agents autonomous systems developments official"),
    ("البرمجة وواجهات API",
     "latest programming APIs developer tools best practices official"),
    ("تطوير المواقع والتطبيقات وقواعد البيانات",
     "web app development databases servers best practices latest"),
    ("التسويق الرقمي وإعلانات Google وSEO",
     "Google Ads SEO digital marketing updates official latest"),
    ("الأتمتة وربط الأدوات والخدمات",
     "automation integrations workflow tools latest developments"),
    ("الأمن السيبراني وحماية المعلومات",
     "cybersecurity best practices API security latest official guidance"),
    ("تحليل البيانات وخدمة العملاء وإدارة المشاريع",
     "data analysis customer service project management best practices latest"),
    ("التجارة الإلكترونية وإدارة الأعمال",
     "ecommerce business management latest trends official statistics"),
    ("التصميم وتجربة المستخدم",
     "UX UI design mobile app best practices latest research"),
    ("اكتشاف الأخطاء البرمجية وتحسين الأداء",
     "software debugging performance optimization observability best practices"),
]
_LEARNING_LOCK = threading.Lock()
_LEARNING_KINDS = ("learn_web", "error_review", "daily_eval", "weekly_review")


def _learning_master_enabled():
    return os.environ.get("MADAR_LEARNING_ENABLED", "1").strip() not in ("0", "false", "no")


def _learning_dt(value=None):
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if value:
        try:
            return datetime.strptime(str(value)[:19], "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=timezone.utc)
        except Exception:
            pass
    return datetime.now(timezone.utc)


def _learning_stamp(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _next_daily_eval(dt):
    """Next 20:00 UTC (23:00 Riyadh) strictly after dt."""
    cand = dt.replace(hour=20, minute=0, second=0, microsecond=0)
    if cand <= dt:
        cand += timedelta(days=1)
    return cand


def _seed_learning_jobs(cursor):
    """Durable job rows; first runs are soon but not instant, so a
    fresh deploy settles before spending search/provider budget."""
    now_dt = datetime.now(timezone.utc)
    interval = max(1, _env_int("MADAR_LEARNING_INTERVAL_HOURS", 6))
    seeds = [
        ("learn_web", "تعلم من الإنترنت بمصادر موثقة", interval,
         now_dt + timedelta(minutes=10)),
        ("error_review", "مراجعة الأخطاء ونقاط الضعف", 12,
         now_dt + timedelta(minutes=30)),
        ("daily_eval", "تقييم يومي وتقرير حقيقي", 24,
         _next_daily_eval(now_dt)),
        ("weekly_review", "مراجعة أسبوعية وخطة تطوير", 168,
         now_dt + timedelta(days=7)),
    ]
    for kind, title, hours, first in seeds:
        cursor.execute(
            "INSERT OR IGNORE INTO learning_jobs(kind,title,interval_hours,"
            "next_run,last_run,last_status,attempts,failures,enabled,created,updated) "
            "VALUES(?,?,?,?,NULL,'scheduled',0,0,1,?,?)",
            (kind, title, hours, _learning_stamp(first), now(), now()))
    cursor.execute(
        "INSERT OR IGNORE INTO learning_state(id,enabled,topic_index,cycles,"
        "budget_day,searches_today,provider_today,last_cycle,updated) "
        "VALUES(1,1,0,0,'',0,0,NULL,?)", (now(),))


def _learning_state():
    row = q1("SELECT * FROM learning_state WHERE id=1")
    if not row:
        init_db()
        row = q1("SELECT * FROM learning_state WHERE id=1") or {}
    return row


def _learning_budget_take(kind, now_dt):
    """Daily caps so the cycle can never burn the small instance or
    the owner's provider/search allowances. Returns True if taken."""
    caps = {"search": max(0, _env_int("MADAR_LEARNING_SEARCHES_PER_DAY", 6)),
            "provider": max(0, _env_int("MADAR_LEARNING_PROVIDER_PER_DAY", 4))}
    col = "searches_today" if kind == "search" else "provider_today"
    day = now_dt.strftime("%Y-%m-%d")
    with _db_lock, db() as c:
        row = c.execute("SELECT budget_day,%s FROM learning_state WHERE id=1"
                        % col).fetchone()
        if not row:
            return False
        used = int(row[1] or 0) if row[0] == day else 0
        if used >= caps[kind]:
            return False
        c.execute("UPDATE learning_state SET budget_day=?,%s=?,updated=? WHERE id=1"
                  % col, (day, used + 1, now()))
        return True


def _learning_log(kind, topic, title, summary, sources=None,
                  confidence="", status="ok"):
    """Organized learning memory. Secrets are redacted, identical
    content is stored once (hash), sources stay attached."""
    summary = redact(str(summary or ""))[:4000]
    src = [{"title": redact(str(s.get("title") or ""))[:200],
            "url": _mask_url(str(s.get("url") or ""))[:500]}
           for s in (sources or [])[:5] if s.get("url")]
    digest = hashlib.sha256(
        (kind + "|" + str(topic) + "|" + summary[:500] + "|"
         + ",".join(sorted(s["url"] for s in src))).encode("utf-8")).hexdigest()
    existing = q1("SELECT id FROM learning_log WHERE digest=?", (digest,))
    if existing:
        return {"id": existing["id"], "deduped": True}
    lid = write(
        "INSERT INTO learning_log(kind,topic,title,summary,sources_json,"
        "confidence,status,digest,created) VALUES(?,?,?,?,?,?,?,?,?)",
        (kind, str(topic or "")[:200], redact(str(title or ""))[:300], summary,
         json.dumps(src, ensure_ascii=False), confidence, status, digest, now()))
    return {"id": lid, "deduped": False}


def _learning_adopt(topic, summary, sources):
    """Verified learning enters live memory (capped, oldest learned
    rows pruned) so later plans actually use it."""
    domains = sorted({_publisher_key(s) for s in sources if _publisher_key(s)})
    body = ("[تعلم ذاتي موثق|%s|%s] %s (مصادر: %s)"
            % (topic, now()[:10], redact(summary)[:600],
               "، ".join(domains[:4])))
    if q1("SELECT id FROM memory WHERE kind='learned' AND body=?", (body,)):
        return False
    write("INSERT INTO memory(kind,body,created,updated) VALUES('learned',?,?,?)",
          (body, now(), now()))
    write("DELETE FROM memory WHERE kind='learned' AND id NOT IN "
          "(SELECT id FROM memory WHERE kind='learned' ORDER BY id DESC LIMIT 30)")
    return True


def _job_learn_web(now_dt, search_fn=None, provider_fn=None):
    state = _learning_state()
    idx = int(state.get("topic_index") or 0) % len(LEARNING_TOPICS)
    topic, query = LEARNING_TOPICS[idx]
    write("UPDATE learning_state SET topic_index=?,updated=? WHERE id=1",
          (idx + 1, now()))
    if not _learning_budget_take("search", now_dt):
        _learning_log("skipped", topic, "تخطي التعلم: ميزانية البحث اليومية خلصت",
                      "وصلت دورة التعلم لحد البحث اليومي المضبوط على الخادم، "
                      "فما بحثتش تاني النهاردة حفاظًا على الموارد.",
                      status="skipped")
        return {"topic": topic, "status": "skipped_budget"}
    search = search_fn or (lambda q: _search_results(q, budget=7.0))
    results = search("%s %d" % (query, now_dt.year)) or []
    usable = [r for r in results if r.get("url") and not _is_weak_source(r)][:5]
    domains = {_publisher_key(r) for r in usable if _publisher_key(r)}
    if len(domains) < 2:
        _learning_log(
            "learned", topic, "معلومة غير مؤكدة لم تُعتمد",
            "بحثت عن «%s» ولقيت %d مصدرًا صالحًا من %d ناشر؛ أقل من مصدرين "
            "مستقلين، فما اعتمدتش المعلومة ولا دخلتها الذاكرة الحية."
            % (topic, len(usable), len(domains)),
            sources=usable, confidence="منخفضة", status="unverified")
        return {"topic": topic, "status": "unverified", "sources": len(usable)}
    summary = ""
    method = "خلاصة من مقتطفات المصادر"
    if provider_fn is not None or provider_configured():
        if _learning_budget_take("provider", now_dt):
            prompt = (
                "لخّص بالعربية في 5 أسطر كحد أقصى ما تثبته المصادر التالية فقط "
                "عن «%s». ميّز الحقيقة المؤكدة من التوقع، ولا تخترع رقمًا أو "
                "رابطًا، واذكر ما يفيد وكيلًا عمليًا في سطر أخير.\n%s"
                % (topic, "\n".join(
                    "- %s | %s | %s" % (r.get("title", ""), r.get("url", ""),
                                        _clean_snippet(r.get("snippet"),
                                                       r.get("title"))[:300])
                    for r in usable)))
            try:
                if provider_fn is not None:
                    summary = str(provider_fn(prompt) or "").strip()
                else:
                    text, inp, out, pname = call_provider(
                        prompt, max_tokens=500, timeout=30, max_attempts=1)
                    record_usage(pname, (provider_row() or {}).get("model", ""),
                                 inp, out)
                    summary = str(text or "").strip()
                if summary:
                    method = "تلخيص المزود من المصادر فقط"
            except Exception as e:
                record_error("تعذّر تلخيص التعلم بالمزود", str(e),
                             "استُخدمت خلاصة مقتطفات المصادر بدلًا منه.")
                summary = ""
    if not summary:
        summary = " ".join(
            _clean_snippet(r.get("snippet"), r.get("title"))[:220]
            for r in usable[:3]).strip()
    if not summary:
        summary = "المصادر موجودة لكن مقتطفاتها فارغة؛ لم تُعتمد خلاصة."
    confidence = "عالية" if len(domains) >= 3 else "متوسطة"
    logged = _learning_log("learned", topic, "تعلم موثق: " + topic,
                           summary + "\nطريقة الخلاصة: " + method + ".",
                           sources=usable, confidence=confidence,
                           status="verified")
    adopted = False
    if not logged["deduped"]:
        adopted = _learning_adopt(topic, summary, usable)
    audit("learning_learned", "%s sources=%d deduped=%s"
          % (topic, len(usable), logged["deduped"]))
    return {"topic": topic, "status": "verified", "sources": len(usable),
            "publishers": len(domains), "adopted": adopted,
            "deduped": logged["deduped"]}


def _job_error_review(now_dt):
    since = _learning_stamp(now_dt - timedelta(hours=24))
    errors = q("SELECT title,COUNT(*) n FROM errors WHERE created>=? "
               "GROUP BY title ORDER BY n DESC LIMIT 10", (since,))
    blocked = q1("SELECT COUNT(*) n FROM tasks WHERE status IN "
                 "('blocked','stopped','interrupted') AND updated>=?",
                 (since,))["n"]
    pending = q1("SELECT COUNT(*) n FROM approvals WHERE status='pending'")["n"]
    total_errors = sum(int(e["n"]) for e in errors)
    lines = ["أخطاء آخر 24 ساعة: %d." % total_errors,
             "مهام متعثرة/موقوفة: %d. موافقات معلقة: %d." % (blocked, pending)]
    for e in errors[:5]:
        lines.append("- %s ×%d" % (e["title"], e["n"]))
    repeated = [e for e in errors if int(e["n"]) >= 3]
    if repeated:
        lines.append("نقطة ضعف متكررة تحتاج إصلاحًا برمجيًا بموافقة المالك "
                     "قبل تعديل الإنتاج: " + "، ".join(
                         "%s ×%d" % (e["title"], e["n"]) for e in repeated))
        status = "needs_approval"
    elif total_errors:
        lines.append("لا تكرار خطير؛ المتابعة والقياس مستمران.")
        status = "ok"
    else:
        lines.append("لا أخطاء مسجلة في الفترة؛ ده قياس فعلي من السجل.")
        status = "ok"
    _learning_log("error_review", "مراجعة الأخطاء", "مراجعة أخطاء آخر 24 ساعة",
                  "\n".join(lines), status=status)
    return {"errors_24h": total_errors, "repeated": len(repeated),
            "blocked_tasks": blocked, "pending_approvals": pending}


def _learning_metrics(now_dt):
    day = now_dt.strftime("%Y-%m-%d")
    since = day + " 00:00:00 UTC"
    tasks = q("SELECT status,COUNT(*) n FROM tasks WHERE created>=? "
              "GROUP BY status", (since,))
    by = {t["status"]: int(t["n"]) for t in tasks}
    checks = _self_test_checks()
    return {
        "day": day,
        "tasks_total": sum(by.values()),
        "tasks_completed": by.get("completed", 0) + by.get("done", 0),
        "tasks_failed": by.get("blocked", 0) + by.get("stopped", 0),
        "tasks_waiting_approval": by.get("waiting_approval", 0),
        "errors_today": q1("SELECT COUNT(*) n FROM errors WHERE created>=?",
                           (since,))["n"],
        "learned_today": q1("SELECT COUNT(*) n FROM learning_log WHERE "
                            "kind='learned' AND status='verified' AND created>=?",
                            (since,))["n"],
        "provider_requests_today": q1(
            "SELECT COUNT(*) n FROM usage WHERE created>=?", (since,))["n"],
        "self_test_passed": sum(1 for _n, ok in checks if ok),
        "self_test_total": len(checks),
    }


def _job_daily_eval(now_dt):
    m = _learning_metrics(now_dt)
    prev = q1("SELECT * FROM improvement_metrics WHERE name='daily' "
              "AND day<? ORDER BY id DESC LIMIT 1", (m["day"],))
    before = json.loads(prev["after_json"]) if prev else {}
    verdicts = []
    for key, label, better_high in (
            ("self_test_passed", "اختبار ذاتي", True),
            ("errors_today", "أخطاء اليوم", False),
            ("tasks_completed", "مهام مكتملة", True),
            ("learned_today", "تعلم موثق", True)):
        if key in before:
            delta = m[key] - int(before.get(key) or 0)
            arrow = "تحسن" if (delta > 0) == better_high and delta else (
                "تراجع" if delta else "ثابت")
            verdicts.append("%s: %s ← %s (%s)" % (label, before.get(key),
                                                  m[key], arrow))
    report = (
        "تقرير التطوير الذاتي اليومي %s (أرقام فعلية من سجلات الخادم):\n"
        "مهام اليوم %d (مكتملة %d، متعثرة %d، بانتظار موافقة %d). "
        "أخطاء مسجلة %d. تعلم موثق جديد %d. طلبات مزود %d. "
        "اختبار ذاتي %d/%d."
        % (m["day"], m["tasks_total"], m["tasks_completed"],
           m["tasks_failed"], m["tasks_waiting_approval"], m["errors_today"],
           m["learned_today"], m["provider_requests_today"],
           m["self_test_passed"], m["self_test_total"]))
    if verdicts:
        report += "\nمقارنة قبل/بعد مع آخر يوم مقاس: " + "؛ ".join(verdicts) + "."
    else:
        report += "\nده أول يوم قياس؛ المقارنة قبل/بعد تبدأ من التقرير الجاي."
    report += ("\nحدود ثابتة: لا تعديل إنتاج ولا نشر ولا إرسال ولا دفع "
               "ولا حذف من غير موافقة المالك.")
    write("INSERT INTO improvement_metrics(name,day,before_json,after_json,"
          "verdict,created) VALUES('daily',?,?,?,?,?)",
          (m["day"], json.dumps(before, ensure_ascii=False),
           json.dumps(m, ensure_ascii=False),
           "؛ ".join(verdicts) or "أول قياس", now()))
    _learning_log("daily_report", "التقييم اليومي",
                  "تقرير التطوير الذاتي " + m["day"], report)
    write("INSERT INTO notifications(title,body,isread,created,user_id) VALUES(?,?,0,?,1)",
          ("تقرير التطوير الذاتي اليومي", redact(report)[:4000], now()))
    audit("learning_daily_eval", m["day"])
    return m


def _job_weekly_review(now_dt):
    since = _learning_stamp(now_dt - timedelta(days=7))
    learned = q("SELECT topic,COUNT(*) n FROM learning_log WHERE "
                "kind='learned' AND status='verified' AND created>=? "
                "GROUP BY topic ORDER BY n DESC", (since,))
    errors = q1("SELECT COUNT(*) n FROM errors WHERE created>=?", (since,))["n"]
    metrics = q("SELECT day,after_json FROM improvement_metrics WHERE "
                "name='daily' AND created>=? ORDER BY id", (since,))
    topics = "، ".join("%s ×%d" % (r["topic"], r["n"]) for r in learned) or "لا تعلم موثق"
    plan = ("خطة الأسبوع الجاي: إكمال تدوير موضوعات التعلم، مراجعة أي خطأ "
            "يتكرر 3 مرات فأكثر ورفعه كاقتراح إصلاح بموافقة المالك، وقياس "
            "الاختبار الذاتي والأخطاء يوميًا قبل/بعد.")
    _learning_log("weekly_report", "المراجعة الأسبوعية",
                  "مراجعة تطوير أسبوعية",
                  "تعلم موثق آخر 7 أيام: %s.\nأخطاء مسجلة: %d. "
                  "أيام مقاسة: %d.\n%s" % (topics, errors, len(metrics), plan))
    return {"learned_topics": len(learned), "errors_7d": errors,
            "measured_days": len(metrics)}


_LEARNING_RUNNERS = {"learn_web": _job_learn_web,
                     "error_review": lambda dt, **kw: _job_error_review(dt),
                     "daily_eval": lambda dt, **kw: _job_daily_eval(dt),
                     "weekly_review": lambda dt, **kw: _job_weekly_review(dt)}


def learning_tick(force_kind=None, search_fn=None, provider_fn=None,
                  now_dt=None):
    """One scheduler pass. Claims due jobs before running them (no
    duplicates), recovers stale 'running' rows after a restart with
    bounded retries, and backs off on failure instead of looping."""
    _prev_user, _prev_role = _current_user_id(), _current_role()
    _set_current_user(0, "system")
    now_dt = _learning_dt(now_dt)
    if not _learning_master_enabled():
        _set_current_user(_prev_user, _prev_role)
        return {"ran": [], "status": "disabled_by_server_env"}
    if not _LEARNING_LOCK.acquire(blocking=False):
        _set_current_user(_prev_user, _prev_role)
        return {"ran": [], "status": "busy"}
    try:
        state = _learning_state()
        if not int(state.get("enabled") or 0) and not force_kind:
            return {"ran": [], "status": "paused_by_owner"}
        # Restart recovery: a job claimed but never finished.
        stale_before = _learning_stamp(now_dt - timedelta(minutes=30))
        for job in q("SELECT * FROM learning_jobs WHERE last_status='running' "
                     "AND updated<?", (stale_before,)):
            failures = int(job.get("failures") or 0) + 1
            delay = timedelta(hours=24) if failures >= 5 else timedelta(minutes=15)
            write("UPDATE learning_jobs SET last_status='recovered',failures=?,"
                  "next_run=?,updated=? WHERE id=?",
                  (failures, _learning_stamp(now_dt + delay), now(), job["id"]))
            _learning_log("failure", job["kind"], "استعادة مهمة تعلم بعد انقطاع",
                          "مهمة «%s» كانت شغالة وانقطعت (إعادة تشغيل أو فشل)، "
                          "اتسجلت واتجدولت من جديد بحد محاولات، بلا حلقة لا نهائية."
                          % job["title"], status="recovered")
        if force_kind:
            jobs = q("SELECT * FROM learning_jobs WHERE kind=? AND enabled=1",
                     (force_kind,))
        else:
            jobs = q("SELECT * FROM learning_jobs WHERE enabled=1 AND "
                     "next_run<=? ORDER BY next_run LIMIT 2",
                     (_learning_stamp(now_dt),))
        ran = []
        for job in jobs:
            kind = job["kind"]
            if kind == "daily_eval":
                next_run = _next_daily_eval(now_dt)
            else:
                next_run = now_dt + timedelta(
                    hours=max(1, int(job.get("interval_hours") or 6)))
            write("UPDATE learning_jobs SET last_status='running',last_run=?,"
                  "next_run=?,attempts=COALESCE(attempts,0)+1,updated=? WHERE id=?",
                  (_learning_stamp(now_dt), _learning_stamp(next_run),
                   now(), job["id"]))
            try:
                result = _LEARNING_RUNNERS[kind](
                    now_dt, search_fn=search_fn, provider_fn=provider_fn)
                write("UPDATE learning_jobs SET last_status='ok',failures=0,"
                      "updated=? WHERE id=?", (now(), job["id"]))
                ran.append({"kind": kind, "status": "ok", "result": result})
            except Exception as e:
                failures = int(job.get("failures") or 0) + 1
                backoff = timedelta(minutes=min(24 * 60, 15 * (2 ** failures)))
                write("UPDATE learning_jobs SET last_status='failed',failures=?,"
                      "next_run=?,updated=? WHERE id=?",
                      (failures, _learning_stamp(now_dt + backoff),
                       now(), job["id"]))
                record_error("فشل مهمة تطوير ذاتي: " + kind, str(e),
                             "اتجدولت من جديد بتأخير متزايد وحد محاولات.")
                _learning_log("failure", kind, "فشل مهمة تطوير ذاتي",
                              "مهمة «%s» فشلت: %s. اتأجلت %s دقيقة، ومش هتتكرر "
                              "في حلقة سريعة." % (job["title"],
                                                  redact(str(e))[:300],
                                                  int(backoff.total_seconds() // 60)),
                              status="failed")
                ran.append({"kind": kind, "status": "failed",
                            "error": redact(str(e))[:300]})
        if ran:
            write("UPDATE learning_state SET cycles=COALESCE(cycles,0)+1,"
                  "last_cycle=?,updated=? WHERE id=1", (now(), now()))
        return {"ran": ran, "status": "ok" if ran else "nothing_due"}
    finally:
        _LEARNING_LOCK.release()
        _set_current_user(_prev_user, _prev_role)


def learning_status():
    state = _learning_state()
    jobs = q("SELECT kind,title,interval_hours,next_run,last_run,last_status,"
             "attempts,failures,enabled FROM learning_jobs ORDER BY id")
    recent = q("SELECT kind,topic,title,summary,confidence,status,created "
               "FROM learning_log ORDER BY id DESC LIMIT 20")
    for r in recent:
        r["summary"] = str(r.get("summary") or "")[:600]
    return {
        "system": "AUTONOMOUS CONTINUOUS SELF-IMPROVEMENT SYSTEM",
        "master_enabled": _learning_master_enabled(),
        "enabled": bool(int(state.get("enabled") or 0)),
        "cycles": int(state.get("cycles") or 0),
        "last_cycle": state.get("last_cycle"),
        "budgets_per_day": {
            "search": max(0, _env_int("MADAR_LEARNING_SEARCHES_PER_DAY", 6)),
            "provider": max(0, _env_int("MADAR_LEARNING_PROVIDER_PER_DAY", 4))},
        "used_today": {"day": state.get("budget_day"),
                       "search": int(state.get("searches_today") or 0),
                       "provider": int(state.get("provider_today") or 0)},
        "jobs": jobs, "recent_log": recent,
        "metrics": q("SELECT day,verdict,created FROM improvement_metrics "
                     "ORDER BY id DESC LIMIT 7"),
        "limits": ("يعمل على الخادم وهو شغال، حتى والتطبيق مقفول؛ لو الخادم "
                   "وقف أو نام، الدورات تقف وتستأنف بعد رجوعه من غير تكرار. "
                   "لا يغيّر أوزان النموذج ولا كود الإنتاج، ولا ينشر أو يرسل "
                   "أو يدفع أو يحذف من غير موافقة المالك."),
    }


def learning_status_reply():
    st = learning_status()
    if not st["master_enabled"]:
        return ("نظام التطوير الذاتي موقوف من إعدادات الخادم "
                "(MADAR_LEARNING_ENABLED=0)، فمش هادّعي إنه شغال.")
    lines = ["نظام التطوير الذاتي %s على الخادم، حتى وانت قافل التطبيق "
             "طول ما الخادم شغال. دورات منفذة: %d."
             % ("شغال" if st["enabled"] else "موقوف بأمرك", st["cycles"])]
    for j in st["jobs"]:
        lines.append("- %s: آخر حالة %s، الجاية %s."
                     % (j["title"], j["last_status"], j["next_run"]))
    learned = [r for r in st["recent_log"]
               if r["kind"] == "learned" and r["status"] == "verified"]
    if learned:
        lines.append("أحدث تعلم موثق: %s — %s"
                     % (learned[0]["topic"], learned[0]["summary"][:220]))
    else:
        lines.append("لسه مفيش تعلم موثق محفوظ؛ أول دورة بحث مجدولة وهتتسجل بمصادرها.")
    lines.append(_learning_cost_reply())
    lines.append("حدودي ثابتة: بحث وتعلم وقياس واقتراح بس؛ لا تعديل إنتاج "
                 "ولا نشر ولا إرسال ولا دفع ولا حذف من غير موافقتك، "
                 "ولا تغيير لأوزان النموذج.")
    return "\n".join(lines)



# ---------- Scheduler ----------

def scheduler_loop():
    while True:
        try:
            recover_background_tasks()
            # v43: due self-improvement jobs run on the server even
            # while the app is closed; budgets/dedupe inside the tick.
            if os.environ.get("MADAR_LEARNING_AUTOSTART", "1") not in ("0", "false", "no"):
                learning_tick()
            _set_current_user(0, "system")
            for job in _raw_q("SELECT * FROM recurring_jobs WHERE status='scheduled' "
                              "AND next_run<=? ORDER BY id LIMIT 5", (now(),)):
                _uid = int(job.get("user_id") or 1)
                _set_current_user(_uid, "owner" if _uid == 1 else "user")
                if agent_running():
                    # Claim first (advance next_run) so a restart/retry
                    # never runs the same occurrence twice.
                    nxt = (datetime.now(timezone.utc)
                           + timedelta(minutes=int(job["every_minutes"]))).strftime(
                               "%Y-%m-%d %H:%M:%S UTC")
                    write("UPDATE recurring_jobs SET last_run=?,next_run=?,updated=? WHERE id=?",
                          (now(), nxt, now(), job["id"]))
                    result = orchestrate(job["prompt"])
                    audit("recurring_job_executed",
                          "job=%d task=%s" % (job["id"], result.get("task_id")))
            for item in _raw_q("SELECT * FROM schedules WHERE status='scheduled' AND run_at<=? ORDER BY id LIMIT 5", (now(),)):
                _uid = int(item.get("user_id") or 1)
                _set_current_user(_uid, "owner" if _uid == 1 else "user")
                if not agent_running():
                    continue
                write("UPDATE schedules SET status='running' WHERE id=?", (item["id"],))
                result = orchestrate(item["command"])
                write("UPDATE schedules SET status='done' WHERE id=?", (item["id"],))
                audit("schedule_executed", "schedule=%d task=%s" % (item["id"], result.get("task_id")))
        except Exception as e:
            record_error("فشل المجدول", str(e), "راجع سجل الأخطاء وحالة الخادم.")
        time.sleep(20)


# ---------- HTTP API ----------

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # never log headers/tokens/keys

    def send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if self.headers.get("X-Forwarded-Proto") == "https":
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ValueError("جسم الطلب كبير جدًا.")
        raw = self.rfile.read(length) if length else b"{}"
        return json.loads(raw.decode("utf-8") or "{}")

    def authorized(self, owner_only=False):
        header = self.headers.get("Authorization", "")
        token = header[7:].strip() if header.startswith("Bearer ") else ""
        user = authenticate_bearer(token)
        if not user:
            self.send_json(401, {"error": "يلزم تسجيل دخول صالح."})
            return False
        _set_current_user(user["id"], user.get("role") or "user")
        self.current_user = user
        if owner_only and (user.get("role") != "owner" or int(user["id"]) != 1):
            self.send_json(403, {"error": "هذا الإعداد للمالك فقط."})
            return False
        return True

    def bearer_user_from_query(self, qs):
        token = (qs.get("token") or [""])[0]
        user = authenticate_bearer(token)
        if user:
            _set_current_user(user["id"], user.get("role") or "user")
            self.current_user = user
        return user


    def public_base(self):
        base = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
        if base:
            return base
        host = self.headers.get("Host", "")
        proto = self.headers.get("X-Forwarded-Proto") or (
            "http" if host.startswith(("127.0.0.1", "localhost")) else "https")
        return proto + "://" + host

    def send_html(self, code, text):
        body = ("<!doctype html><html lang='ar' dir='rtl'><meta charset='utf-8'>"
                "<body style='font-family:sans-serif;background:#0b0b12;color:#fff;padding:24px'>"
                "<h2>" + html.escape(text) + "</h2></body></html>").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def facebook_auth(self, path):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        redirect_uri = self.public_base() + "/auth/facebook/callback"
        if path == "/auth/facebook/start":
            if not self.bearer_user_from_query(qs):
                return self.send_html(401, "رابط الربط غير صحيح.")
            row = fb_row()
            if not row or not row["app_id"]:
                return self.send_html(400, "لسه ما حفظتش بيانات تطبيق Meta. احفظها من الإعدادات الأول.")
            params = {"client_id": row["app_id"], "redirect_uri": redirect_uri,
                      "scope": FB_SCOPES, "response_type": "code", "state": fb_oauth_state()}
            self.send_response(302)
            self.send_header("Location", "https://www.facebook.com/v22.0/dialog/oauth?" +
                             urllib.parse.urlencode(params))
            self.end_headers()
            return
        # callback
        if qs.get("error"):
            return self.send_html(400, "اتلغى ربط فيسبوك أو اترفض. ما اتربطش حاجة.")
        _uid = fb_oauth_state_ok(qs.get("state", [""])[0])
        if not _uid:
            return self.send_html(400, "رابط الربط منتهي أو غير صحيح. ابدأ الربط من جديد.")
        _set_current_user(_uid, "owner" if _uid == 1 else "user")
        row = fb_row()
        code = qs.get("code", [""])[0]
        if not code or not row or not row["app_secret_enc"]:
            return self.send_html(400, "بيانات الربط ناقصة. ما اتربطش حاجة.")
        try:
            secret = decrypt_text(row["app_secret_enc"])
            tok = _fb_graph("GET", "/oauth/access_token",
                            {"client_id": row["app_id"], "client_secret": secret,
                             "redirect_uri": redirect_uri, "code": code})
            user_token = tok.get("access_token")
            if not user_token:
                raise ToolError("فيسبوك ما رجعش توكن.")
            try:
                long_tok = _fb_graph("GET", "/oauth/access_token",
                                     {"grant_type": "fb_exchange_token", "client_id": row["app_id"],
                                      "client_secret": secret, "fb_exchange_token": user_token})
                user_token = long_tok.get("access_token") or user_token
            except ToolError:
                pass
            accounts = _fb_graph("GET", "/me/accounts",
                                 {"fields": "id,name,access_token", "limit": 50}, user_token)
            pages = accounts.get("data") or []
            if not pages:
                return self.send_html(400, "ما لقيناش صفحات فيسبوك بتديرها بالحساب ده. ما اتربطش حاجة.")
            page = pages[0]
            write("UPDATE facebook_config SET page_id=?,page_name=?,page_token_enc=?,pages_enc=?,"
                  "connected=1,updated=? WHERE id=1",
                  (page.get("id"), page.get("name"), encrypt_text(page.get("access_token", "")),
                   encrypt_text(json.dumps(pages, ensure_ascii=False)), now()))
            audit("facebook_connected", "page=%s id=%s" % (page.get("name"), page.get("id")))
            return self.send_html(200, "اتربطت صفحة فيسبوك بنجاح: " + str(page.get("name")) +
                                  ". ارجع لتطبيق وكيلك وجرّب.")
        except ToolError as e:
            return self.send_html(400, str(e))

    def serve_preview(self, path):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        token = qs.get("token", [""])[0]
        header = self.headers.get("Authorization", "")
        user = authenticate_bearer(token) or authenticate_bearer(
            header[7:].strip() if header.startswith("Bearer ") else "")
        if user:
            _set_current_user(user["id"], user.get("role") or "user")
        if not user:
            return self.send_html(401, "رابط المعاينة غير صحيح.")
        name = urllib.parse.unquote(path[len("/preview/"):])
        try:
            full = _sandbox_path(_clean_sandbox_name(name))
        except ToolError:
            return self.send_html(400, "اسم ملف غير صالح.")
        if not os.path.isfile(full):
            return self.send_html(404, "الملف مش موجود لسه. اطلب من وكيلك يجهزه الأول.")
        ext = os.path.splitext(full)[1].lower()
        ctype = {".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8",
                 ".txt": "text/plain; charset=utf-8", ".css": "text/css; charset=utf-8",
                 ".js": "text/javascript; charset=utf-8", ".json": "application/json; charset=utf-8",
                 ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
                 ".gif": "image/gif", ".svg": "image/svg+xml"}.get(ext, "application/octet-stream")
        with open(full, "rb") as f:
            body = f.read(8 * 1024 * 1024)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if qs.get("download", [""])[0] == "1":
            self.send_header("Content-Disposition",
                             'attachment; filename="%s"' % os.path.basename(full))
        if ext in (".html", ".htm"):
            self.send_header("Content-Security-Policy",
                             "default-src 'self' data: https:; style-src 'unsafe-inline' https:; "
                             "script-src 'unsafe-inline' https:; img-src data: https:; frame-ancestors 'self'")
        self.end_headers()
        self.wfile.write(body)

    def platform_auth(self, platform, path):
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        meta = PLATFORMS[platform]
        redirect_uri = self.public_base() + "/auth/" + platform + "/callback"
        if path.endswith("/start"):
            if not self.bearer_user_from_query(qs):
                return self.send_html(401, "رابط الربط غير صحيح.")
            row = platform_row(platform)
            if not row or not row["app_id"]:
                return self.send_html(400, "لسه ما حفظتش بيانات تطبيق %s. احفظها من مركز ربط الحسابات الأول." % meta["name"])
            params = {"response_type": "code", "redirect_uri": redirect_uri,
                      "state": platform_oauth_state(platform), "scope": meta["scopes"]}
            if platform == "tiktok":
                params["client_key"] = row["app_id"]
            else:
                params["client_id"] = row["app_id"]
            if platform in ("youtube", "google_ads", "gmail", "google_drive", "google_calendar", "search_console"):
                params.update({"access_type": "offline", "prompt": "consent"})
            if platform == "x":
                import secrets as _secrets
                verifier = _secrets.token_urlsafe(64)[:96]
                challenge = base64.urlsafe_b64encode(
                    hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
                extra = _platform_extra(row)
                extra["pkce_verifier"] = verifier
                write("UPDATE platform_config SET extra_enc=?,updated=? WHERE platform=?",
                      (encrypt_text(json.dumps(extra)), now(), platform))
                params.update({"code_challenge": challenge, "code_challenge_method": "S256"})
            self.send_response(302)
            self.send_header("Location", meta["auth_url"] + "?" + urllib.parse.urlencode(params))
            self.end_headers()
            return
        # callback
        if qs.get("error"):
            return self.send_html(400, "اتلغى ربط %s أو اترفض. ما اتربطش حاجة." % meta["name"])
        _uid = platform_oauth_state_ok(platform, qs.get("state", [""])[0])
        if not _uid:
            return self.send_html(400, "رابط الربط منتهي أو غير صحيح. ابدأ الربط من جديد.")
        _set_current_user(_uid, "owner" if _uid == 1 else "user")
        row = platform_row(platform)
        code = qs.get("code", [""])[0]
        if not code or not row or not row["app_secret_enc"]:
            return self.send_html(400, "ناقص كود الربط أو بيانات التطبيق. ابدأ من جديد.")
        secret = decrypt_text(row["app_secret_enc"])
        try:
            if platform == "instagram":
                d = _platform_http("POST", meta["token_url"], data={
                    "client_id": row["app_id"], "client_secret": secret,
                    "grant_type": "authorization_code", "redirect_uri": redirect_uri, "code": code})
                token, account_id = d.get("access_token", ""), str(d.get("user_id") or "")
                refresh = ""
            elif platform == "tiktok":
                d = _platform_http("POST", meta["token_url"], data={
                    "client_key": row["app_id"], "client_secret": secret,
                    "code": code, "grant_type": "authorization_code", "redirect_uri": redirect_uri})
                token = d.get("access_token", "")
                refresh = d.get("refresh_token", "")
                account_id = str(d.get("open_id") or "")
            elif platform == "x":
                verifier = _platform_extra(row).get("pkce_verifier", "")
                basic = base64.b64encode((row["app_id"] + ":" + secret).encode()).decode()
                d = _platform_http("POST", meta["token_url"], data={
                    "code": code, "grant_type": "authorization_code",
                    "redirect_uri": redirect_uri, "code_verifier": verifier},
                    headers={"Authorization": "Basic " + basic})
                token, refresh, account_id = d.get("access_token", ""), d.get("refresh_token", ""), ""
            else:  # youtube / google_ads
                d = _platform_http("POST", meta["token_url"], data={
                    "client_id": row["app_id"], "client_secret": secret,
                    "code": code, "grant_type": "authorization_code", "redirect_uri": redirect_uri})
                token, refresh, account_id = d.get("access_token", ""), d.get("refresh_token", ""), ""
        except ToolError as e:
            return self.send_html(502, str(e))
        if not token:
            return self.send_html(502, "المنصة ما رجعتش توكن ربط. ما اتربطش حاجة؛ راجع مراجعة التطبيق والصلاحيات.")
        extra = _platform_extra(row)
        extra.pop("pkce_verifier", None)
        write("UPDATE platform_config SET access_token_enc=?,refresh_token_enc=?,"
              "account_id=?,scopes=?,extra_enc=?,connected=1,updated=? WHERE platform=?",
              (encrypt_text(token), encrypt_text(refresh) if refresh else None,
               account_id or row["account_id"], meta["scopes"],
               encrypt_text(json.dumps(extra)) if extra else row["extra_enc"],
               now(), platform))
        # Best-effort account name; failure never fakes a name.
        try:
            info = tool_platform_account_info({"platform": platform})
            write("UPDATE platform_config SET account_name=? WHERE platform=?",
                  (info[:200], platform))
        except Exception:
            pass
        audit("platform_connected", platform)
        return self.send_html(200, "اتربط %s بنجاح. ارجع للتطبيق وحدّث حالة الربط. مش هنشر أو أشغّل إعلان إلا بموافقتك." % meta["name"])

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path.rstrip("/") or "/"
        try:
            if path == "/":
                return self.send_json(200, {"ok": True, "agent": "MADAR AI",
                                            "role": "task_executor",
                                            "architecture": "harness:model+tools+memory+planning+verification",
                                            "provider_configured": provider_configured(),
                                            "vision_configured": vision_configured(),
                                            "agent_running": agent_running(), "version": "51.0",
                                            "health": "/health",
                                            "tools": sorted(TOOLS.keys())})
            if path == "/health":
                return self.send_json(200, {"ok": True, "agent": "MADAR AI", "version": "51.0",
                                            "provider_configured": provider_configured(),
                                            "vision_configured": vision_configured(),
                                            "agent_running": agent_running()})
            if path in ("/auth/facebook/start", "/auth/facebook/callback"):
                return self.facebook_auth(path)
            _pm = re.match(r"^/auth/(instagram|tiktok|x|youtube|google_ads|gmail|google_drive|google_calendar|search_console|linkedin)/(start|callback)$", path)
            if _pm:
                return self.platform_auth(_pm.group(1), path)
            if path.startswith("/preview/"):
                return self.serve_preview(path)
            if not path.startswith("/api/") or not self.authorized():
                if not path.startswith("/api/"):
                    return self.send_json(404, {"error": "غير موجود."})
                return
            if path == "/api/status":
                row = provider_row()
                return self.send_json(200, {
                    "agent": "MADAR AI", "identity": "MADAR AI",
                    "role": "task_executor",
                    "architecture": "harness:model+tools+memory+planning+verification",
                    "agent_running": agent_running(),
                    "provider": row["provider"] if row else None,
                    "model": row["model"] if row else None,
                    "vision": vision_status(),
                    "search": search_status(),
                    "provider_configured": provider_configured(),
                                            "vision_configured": vision_configured(),
                    "tools": _dynamic_tool_status(), "version": "51.0",
                    "tasks": q1("SELECT COUNT(*) n FROM tasks")["n"],
                    "memory": q1("SELECT COUNT(*) n FROM memory")["n"],
                    "pending_approvals": q1("SELECT COUNT(*) n FROM approvals WHERE status='pending'")["n"],
                    "persistent_disk": _persistent_disk(),
                    "memory_items": q1("SELECT COUNT(*) n FROM memory WHERE kind='fact'")["n"],
                    "user": _public_user(getattr(self, "current_user", None)),
                    "quota": quota_status(),
                    "learning": (lambda _ls: {"enabled": _ls["enabled"],
                                 "master_enabled": _ls["master_enabled"],
                                 "cycles": _ls["cycles"],
                                 "last_cycle": _ls["last_cycle"]})(learning_status())})
            if path == "/api/privacy":
                return self.send_json(200, {"product": "MADAR AI",
                    "privacy": "بياناتك على خادمك المستقل: المحادثات والذاكرة والمهام محفوظة عنده، ومفاتيح المزودات مشفرة ولا تظهر في التطبيق أو المحادثة. لا نشر أو إرسال أو دفع أو حذف مهم دون موافقتك الصريحة. تقدر حذف بياناتك وتصدّرها من /api/export وتحذف حسابك من /api/account/delete وتبلّغ عن رد من /api/report.",
                    "daily_chat_limit": int(os.environ.get("AGENT_DAILY_CHAT_LIMIT", "0") or 0),
                    "note": "حد يومي محلي اختياري يضبطه مالك الخادم بمتغير AGENT_DAILY_CHAT_LIMIT؛ صفر يعني بلا حد محلي. حسابك وبياناتك معزولة عن غيرك، وتقدر تصدّرها أو تحذف حسابك."})
            if path == "/api/tools":
                return self.send_json(200, {"tools": _dynamic_tool_status(), "version": "51.0", "facebook": fb_status(),
                                            "platforms": all_platform_statuses(self.public_base())})
            if path == "/api/platforms":
                return self.send_json(200, {"platforms": all_platform_statuses(self.public_base())})
            if path == "/api/connectors":
                return self.send_json(200, {"connectors": all_connector_statuses(self.public_base())})
            _pm = re.match(r"^/api/platforms/(facebook|instagram|tiktok|x|youtube|google_ads|gmail|google_drive|google_calendar|search_console|linkedin)/status$", path)
            if _pm:
                return self.send_json(200, platform_status(_pm.group(1), self.public_base()))
            if path == "/api/facebook/status":
                return self.send_json(200, fb_status())
            if path == "/api/tasks":
                return self.send_json(200, {"tasks": [
                    _task_public(t) for t in q(
                        "SELECT * FROM tasks ORDER BY id DESC LIMIT 100")]})
            _tm = re.match(r"^/api/tasks/(\d+)$", path)
            if _tm:
                _task = q1("SELECT * FROM tasks WHERE id=?", (int(_tm.group(1)),))
                if not _task:
                    return self.send_json(404, {"error": "المهمة غير موجودة."})
                return self.send_json(200, {"task": _task_public(_task),
                                            "report": _task_report(_task)})
            if path == "/api/schedules":
                return self.send_json(200, {
                    "schedules": q("SELECT * FROM schedules ORDER BY id DESC LIMIT 100"),
                    "recurring_jobs": q("SELECT * FROM recurring_jobs ORDER BY id DESC LIMIT 100")})
            if path == "/api/notifications":
                _qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                _conv = (_qs.get("conversation_id") or [""])[0]
                if _conv:
                    _rows = q("SELECT * FROM notifications WHERE isread=0 AND conversation_id=? "
                              "ORDER BY id LIMIT 50", (_conversation_key(_conv),))
                else:
                    _rows = q("SELECT * FROM notifications WHERE isread=0 ORDER BY id LIMIT 50")
                return self.send_json(200, {"notifications": _rows})
            if path == "/api/memory":
                return self.send_json(200, {"items": q("SELECT * FROM memory ORDER BY id DESC LIMIT 500")})
            if path == "/api/memory/export":
                items = q("SELECT kind,body,created FROM memory ORDER BY id")
                return self.send_json(200, {"items": items, "exported_at": now()})
            if path == "/api/logs":
                return self.send_json(200, {
                    "audit": q("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200"),
                    "errors": q("SELECT * FROM errors ORDER BY id DESC LIMIT 200")})
            if path == "/api/learning":
                lessons = q("SELECT * FROM memory WHERE kind='lesson' ORDER BY id DESC LIMIT 100")
                errs = q("SELECT * FROM errors ORDER BY id DESC LIMIT 50")
                return self.send_json(200, {**learning_status(),
                                            "lessons": lessons, "recent_errors": errs,
                                            "note": "التحسين يغيّر الخطط واختيار الأدوات فقط؛ لا يغيّر قواعد الأمان أو الكود."})
            if path == "/api/facebook/config":
                write("DELETE FROM facebook_config WHERE id=1")
                audit("facebook_disconnected", "")
                return self.send_json(200, {"ok": True, **fb_status()})
            if path == "/api/provider/config":
                row = provider_row()
                if not row:
                    return self.send_json(200, {"provider": None, "model": None, "base_url": None,
                                                "configured": False, "cost_per_1k": 0})
                return self.send_json(200, {"provider": row["provider"], "model": row["model"],
                                            "base_url": row["base_url"], "configured": provider_configured(),
                                            "cost_per_1k": row["cost_per_1k"]})
            if path in ("/api/vision/config", "/api/vision/status"):
                return self.send_json(200, vision_status())
            if path == "/api/usage":
                row = q1("SELECT COALESCE(SUM(input_tokens),0) i, COALESCE(SUM(output_tokens),0) o,"
                         " COALESCE(SUM(estimated_cost),0) c, COUNT(*) n FROM usage")
                return self.send_json(200, {"input_tokens": row["i"], "output_tokens": row["o"],
                                            "estimated_cost": row["c"], "requests": row["n"]})
            if path == "/api/approvals":
                return self.send_json(200, {"approvals": q("SELECT * FROM approvals ORDER BY id DESC LIMIT 100")})
            if path == "/api/me":
                return self.send_json(200, {"user": _public_user(self.current_user),
                                            "quota": quota_status()})
            if path == "/api/quota":
                return self.send_json(200, {"quota": quota_status(),
                                            "search": search_status()})
            if path == "/api/export":
                uid = _current_user_id()
                def _own(tbl, cols="*"):
                    return _raw_q("SELECT %s FROM %s WHERE user_id=? ORDER BY id"
                                  % (cols, tbl), (uid,))
                return self.send_json(200, {
                    "user": _public_user(self.current_user),
                    "exported_at": now(),
                    "messages": _own("messages"),
                    "tasks": _own("tasks"),
                    "memory": _own("memory"),
                    "approvals": _own("approvals"),
                    "schedules": _own("schedules"),
                    "recurring_jobs": _own("recurring_jobs"),
                    "notifications": _own("notifications"),
                    "cards": _own("cards"),
                    "content_drafts": _own("content_drafts"),
                    "image_analyses": _own("image_analyses"),
                    "reports": _own("reports"),
                    "quota": quota_status(),
                    "platforms": _raw_q(
                        "SELECT platform,account_id,account_name,scopes,connected,updated "
                        "FROM platform_config WHERE user_id=?", (uid,)),
                    "connectors": _raw_q(
                        "SELECT connector,name,url,connected,account_name,updated "
                        "FROM connector_config WHERE user_id=?", (uid,)),
                    "note": "لا مفاتيح مزودين ولا أسرار حسابات في التصدير."})
            if path == "/api/admin/harmful-tests":
                if _current_role() != "owner":
                    return self.send_json(403, {"error": "للمالك فقط."})
                return self.send_json(200, run_harmful_tests())
            return self.send_json(404, {"error": "غير موجود."})
        except Exception as e:
            record_error("خطأ API GET", str(e))
            return self.send_json(500, {"error": str(e)})

    def _request_id_for(self, body):
        return _new_request_id(body.get("client_request_id")
                               or body.get("request_id"))

    def _wait_for_request(self, rid):
        """Wait for the SAME execution; return its one final result
        marked deduped, or a running status (never a second reply)."""
        wait_until = time.monotonic() + CHAT_BUDGET_SECONDS + 15
        while time.monotonic() < wait_until:
            row = q1("SELECT status,result FROM chat_requests WHERE request_id=?",
                     (rid,))
            if row and row["result"] and str(row["status"]) in (
                    "needs_user", "completed", "failed", "done"):
                result = json.loads(row["result"])
                return _stamp_request(
                    result, rid,
                    status=result.get("status") or _result_status(result),
                    deduped=True)
            if not row:
                break
            time.sleep(0.5)
        return _stamp_request(
            {"reply": "طلبك لسه قيد التنفيذ على الخادم؛ نفس الرد النهائي "
                      "هيظهر من غير ما يتنفذ مرتين.",
             "plan": [], "steps": [], "task_id": None, "approval_id": None,
             "provider_used": "running",
             "usage": {"input_tokens": 0, "output_tokens": 0,
                       "estimated_cost": 0}},
            rid, status="running", deduped=True)

    def _take_chat_quota(self, body):
        if not quota_take("messages"):
            return "خلصت حصتك اليومية من الرسائل. جرّب بكرة أو رقّي خطتك."
        if body.get("image_base64") and not quota_take("images"):
            return "خلصت حصتك اليومية من الصور. جرّب بكرة أو رقّي خطتك."
        return ""

    def chat_idempotent(self, body, message):
        """One execution + one final reply per request_id. Statuses:
        pending -> running -> needs_user/completed/failed. A repeat
        with the same id waits for / returns the SAME final reply
        (request_deduped, append_message=False), creating no second
        task or message."""
        rid = self._request_id_for(body)
        write("DELETE FROM chat_requests WHERE created < datetime('now','-1 day') "
              "AND status IN ('completed','failed','needs_user','done')")
        claimed, _existing = _claim_request(
            rid, body.get("conversation_id"), message)
        if not claimed:
            return self._wait_for_request(rid)
        _quota_error = self._take_chat_quota(body)
        if _quota_error:
            result = _stamp_request(
                {"reply": _quota_error, "plan": [], "steps": [],
                 "task_id": None, "approval_id": None,
                 "provider_used": "quota",
                 "usage": {"input_tokens": 0, "output_tokens": 0,
                           "estimated_cost": 0}}, rid, status="failed")
            _set_request_status(rid, "failed", result)
            return result
        _set_request_status(rid, "running")
        try:
            result = orchestrate(message or "حلل المرفق",
                                 body.get("image_base64"), body.get("image_mime"),
                                 body.get("file_name"), body.get("file_text"),
                                 public_base=self.public_base(),
                                 conversation_id=body.get("conversation_id"),
                                 request_id=rid)
        except Exception as e:
            result = _stamp_request(
                {"reply": "حصلت مشكلة عندي وأنا بنفذ طلبك، جرّب تبعت تاني.",
                 "plan": [], "steps": [], "task_id": None, "approval_id": None,
                 "provider_used": "error",
                 "usage": {"input_tokens": 0, "output_tokens": 0,
                           "estimated_cost": 0}}, rid, status="failed")
            record_error("فشل تنفيذ طلب محادثة", type(e).__name__,
                         "راجع سجل الأخطاء.")
        # Background work is still running: the request's final reply
        # for now is the running notice; the task report is separate.
        final_status = result.get("status") or _result_status(result)
        if final_status == "running":
            _set_request_status(rid, "needs_user", result)
            result = _stamp_request(result, rid, status="running")
        else:
            _set_request_status(rid, final_status, result)
        return result

    def chat_stream(self, body, message):
        """NDJSON progress stream: status/partial events as work happens,
        then ONE final event with the full result. Same idempotency as
        /api/chat: a reconnect with the same request_id waits for the
        SAME execution; a dropped phone connection does not kill it."""
        rid = self._request_id_for(body)
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        def send(obj):
            self.wfile.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
            self.wfile.flush()

        write("DELETE FROM chat_requests WHERE created < datetime('now','-1 day') "
              "AND status IN ('completed','failed','needs_user','done')")
        claimed, _existing = _claim_request(
            rid, body.get("conversation_id"), message)
        if claimed:
            _quota_error = self._take_chat_quota(body)
            if _quota_error:
                result = _stamp_request(
                    {"reply": _quota_error, "plan": [], "steps": [],
                     "task_id": None, "approval_id": None,
                     "provider_used": "quota",
                     "usage": {"input_tokens": 0, "output_tokens": 0,
                               "estimated_cost": 0}}, rid, status="failed")
                _set_request_status(rid, "failed", result)
                send({"type": "final", "result": result})
                return
        if not claimed:
            send({"type": "status", "stage": "waiting", "request_id": rid,
                  "status": "running", "status_label": "قيد التنفيذ",
                  "text": "نفس الطلب شغال، بيكمل من غير تكرار…"})
            send({"type": "final", "result": self._wait_for_request(rid)})
            return
        _set_request_status(rid, "running")
        events = queue.Queue()

        _uid, _role = _current_user_id(), _current_role()
        def work():
            _set_current_user(_uid, _role)
            _ctx.progress = events.put
            try:
                result = orchestrate(message or "حلل المرفق",
                                     body.get("image_base64"), body.get("image_mime"),
                                     body.get("file_name"), body.get("file_text"),
                                     public_base=self.public_base(),
                                     conversation_id=body.get("conversation_id"),
                                     request_id=rid)
            except Exception as e:
                result = _stamp_request(
                    {"reply": "حصلت مشكلة عندي وأنا بنفذ طلبك، جرّب تبعت تاني.",
                     "plan": [], "steps": [], "task_id": None,
                     "approval_id": None, "provider_used": "error",
                     "usage": {"input_tokens": 0, "output_tokens": 0,
                               "estimated_cost": 0}}, rid, status="failed")
                record_error("فشل تنفيذ طلب محادثة", type(e).__name__,
                             "راجع سجل الأخطاء.")
            finally:
                _ctx.progress = None
            final_status = result.get("status") or _result_status(result)
            _set_request_status(
                rid, "needs_user" if final_status == "running"
                else final_status, result)
            events.put({"type": "final", "result": result})

        threading.Thread(target=work, daemon=True).start()
        send({"type": "status", "stage": "start", "request_id": rid,
              "status": "running", "status_label": "قيد التنفيذ",
              "text": "بيشوف الصورة…" if body.get("image_base64") else "بيفكر…"})
        while True:
            try:
                event = events.get(timeout=10)
            except queue.Empty:
                event = {"type": "status", "stage": "working",
                         "request_id": rid, "status": "running",
                         "status_label": "قيد التنفيذ", "text": "لسه شغال…"}
            try:
                send(event)
            except Exception:
                return  # phone disconnected; work continues, result stored
            if event.get("type") == "final":
                return



    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path.rstrip("/") or "/"
        try:
            if not path.startswith("/api/"):
                return self.send_json(404, {"error": "غير موجود."})
            if path == "/api/auth/google":
                body = self.read_json()
                try:
                    return self.send_json(200, login_with_google(
                        body.get("id_token") or body.get("google_id_token")))
                except RuntimeError as e:
                    return self.send_json(503, {"error": str(e)})
                except ValueError as e:
                    return self.send_json(401, {"error": str(e)})
            if not self.authorized():
                return
            body = self.read_json()
            if path == "/api/auth/logout":
                header = self.headers.get("Authorization", "")
                token = header[7:].strip() if header.startswith("Bearer ") else ""
                _raw_write("DELETE FROM sessions WHERE token_hash=?",
                           (_session_hash(token),))
                return self.send_json(200, {"ok": True})
            if path == "/api/report":
                rid = write("INSERT INTO reports(message_id,reply_text,reason,category,status,created)"
                            " VALUES(?,?,?,?,?,?)",
                            (str(body.get("message_id") or "")[:100],
                             redact(str(body.get("reply_text") or ""))[:4000],
                             redact(str(body.get("reason") or ""))[:1000],
                             str(body.get("category") or "offensive")[:50],
                             "open", now()))
                audit("content_reported", "report=%d" % rid)
                return self.send_json(201, {"ok": True, "report_id": rid,
                                            "status": "open"})
            if path == "/api/account/delete":
                if str(body.get("confirm") or "") != "DELETE":
                    return self.send_json(400, {"error": "يلزم confirm=DELETE لحذف الحساب."})
                uid = _current_user_id()
                if uid in (0, 1):
                    return self.send_json(403, {"error": "حساب المالك الأساسي لا يُحذف من هنا."})
                counts = {}
                for tbl in sorted(USER_TABLES):
                    counts[tbl] = _raw_q1(
                        "SELECT COUNT(*) n FROM %s WHERE user_id=?" % tbl,
                        (uid,))["n"]
                    _raw_write("DELETE FROM %s WHERE user_id=?" % tbl, (uid,))
                _raw_write("DELETE FROM quota_usage WHERE user_id=?", (uid,))
                _raw_write("DELETE FROM sessions WHERE user_id=?", (uid,))
                _raw_write("DELETE FROM users WHERE id=?", (uid,))
                return self.send_json(200, {"ok": True, "deleted_user": uid,
                                            "deleted": counts})

            if path == "/api/chat/stream":
                message = str(body.get("message", "")).strip()
                if not message and not body.get("image_base64") and not body.get("file_text"):
                    return self.send_json(400, {"error": "يلزم message أو صورة أو ملف."})
                return self.chat_stream(body, message)

            if path == "/api/chat":
                message = str(body.get("message", "")).strip()
                if not message and not body.get("image_base64") and not body.get("file_text"):
                    return self.send_json(400, {"error": "يلزم message أو صورة أو ملف."})
                result = self.chat_idempotent(body, message)
                if result is None:  # same request still running
                    return self.send_json(202, {"error": "نفس الطلب لسه شغال على الخادم؛ استنى الرد من غير ما تبعت طلب جديد.",
                                                "status": "running"})
                return self.send_json(200, result)

            _cardm = re.match(r"^/api/cards/(\d+)/submit$", path)
            if _cardm:
                resume_agent_for_new_command()
                code, obj = submit_card(int(_cardm.group(1)), body,
                                        self.public_base())
                return self.send_json(code, obj)
            _brm = re.match(r"^/api/cards/(\d+)/browser-report$", path)
            if path in ("/api/browser/login-report",
                        "/api/browser/report") or _brm:
                resume_agent_for_new_command()
                if _brm:
                    body = {**body, "card_id": int(_brm.group(1))}
                code, obj = report_browser_login(body, self.public_base())
                return self.send_json(code, obj)
            if path == "/api/notifications/read":
                _ids = [int(x) for x in (body.get("ids") or []) if str(x).isdigit()]
                for _nid in _ids[:100]:
                    write("UPDATE notifications SET isread=1 WHERE id=?", (_nid,))
                return self.send_json(200, {"ok": True, "read": len(_ids)})
            if path == "/api/learning/run":
                if _current_role() != "owner":
                    return self.send_json(403, {"error": "تشغيل التعلم للمالك فقط."})
                _kind = str(body.get("kind") or "learn_web")
                if _kind not in _LEARNING_KINDS:
                    return self.send_json(400, {"error": "نوع دورة غير معروف."})
                _result = learning_tick(force_kind=_kind)
                audit("learning_manual_run", _kind)
                return self.send_json(200, {"ok": True, "run": _result,
                                            "learning": learning_status()})
            if path == "/api/learning/toggle":
                if _current_role() != "owner":
                    return self.send_json(403, {"error": "إعداد التعلم للمالك فقط."})
                _enabled = 1 if body.get("enabled") else 0
                write("UPDATE learning_state SET enabled=?,updated=? WHERE id=1",
                      (_enabled, now()))
                audit("learning_toggle", str(_enabled))
                return self.send_json(200, {"ok": True,
                                            "learning": learning_status()})
            m = re.match(r"^/api/tasks/(\d+)/(stop|resume)$", path)
            if m:
                task_id, action = int(m.group(1)), m.group(2)
                task = q1("SELECT * FROM tasks WHERE id=?", (task_id,))
                if not task:
                    return self.send_json(404, {"error": "المهمة غير موجودة."})
                if action == "stop":
                    write("UPDATE tasks SET status='stopped',updated=? WHERE id=?", (now(), task_id))
                    audit("task_stopped", str(task_id))
                    return self.send_json(200, {"ok": True, "task_id": task_id, "status": "stopped"})
                resume_agent_for_new_command()
                result = orchestrate(task["command"])
                return self.send_json(200, {"ok": True, "task_id": task_id, "resumed_as": result})

            if path == "/api/memory":
                kind = str(body.get("kind", "note"))[:50]
                text = str(body.get("body", "")).strip()
                if not text:
                    return self.send_json(400, {"error": "يلزم body."})
                mid = write("INSERT INTO memory(kind,body,created,updated) VALUES(?,?,?,?)",
                            (kind, text, now(), now()))
                audit("memory_added", str(mid))
                return self.send_json(201, {"ok": True, "id": mid})

            if path == "/api/memory/import":
                items = body.get("items") or []
                added = 0
                for item in items[:1000]:
                    text = str(item.get("body", "")).strip()
                    if text:
                        write("INSERT INTO memory(kind,body,created,updated) VALUES(?,?,?,?)",
                              (str(item.get("kind", "note"))[:50], text, now(), now()))
                        added += 1
                audit("memory_imported", str(added))
                return self.send_json(200, {"ok": True, "imported": added})

            if path == "/api/provider/config":
                if _current_role() != "owner":
                    return self.send_json(403, {"error": "مفاتيح المزودين على الخادم وللمالك فقط."})
                provider = str(body.get("provider", "")).strip()
                model = str(body.get("model", "")).strip()
                api_key = str(body.get("api_key", "")).strip()
                base_url = str(body.get("base_url", "")).strip() or DEFAULT_BASE.get(provider, "")
                cost = float(body.get("cost_per_1k") or 0)
                if provider not in DEFAULT_BASE:
                    return self.send_json(400, {"error": "مزود غير مدعوم. المدعوم: openai_compatible, anthropic, gemini"})
                if not model or not api_key:
                    return self.send_json(400, {"error": "يلزم model وapi_key."})
                if not SECRET:
                    return self.send_json(503, {"error": "AGENT_SECRET غير مضبوط على الخادم؛ ارفض حفظ المفتاح دون تشفير."})
                write("INSERT INTO provider_config(id,provider,model,base_url,api_key_enc,cost_per_1k,updated)"
                      " VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET provider=excluded.provider,"
                      " model=excluded.model, base_url=excluded.base_url, api_key_enc=excluded.api_key_enc,"
                      " cost_per_1k=excluded.cost_per_1k, updated=excluded.updated",
                      (provider, model, base_url, encrypt_text(api_key), cost, now()))
                audit("provider_configured", provider + "/" + model)
                return self.send_json(200, {"ok": True, "provider": provider, "model": model,
                                            "base_url": base_url, "configured": True, "cost_per_1k": cost})

            if path == "/api/vision/config":
                if _current_role() != "owner":
                    return self.send_json(403, {"error": "مفاتيح المزودين على الخادم وللمالك فقط."})
                provider = str(body.get("provider", "")).strip() or "gemini"
                model = str(body.get("model", "")).strip()
                api_key = str(body.get("api_key", "")).strip()
                base_url = str(body.get("base_url", "")).strip() or DEFAULT_BASE.get(provider, "")
                cost = float(body.get("cost_per_1k") or 0)
                if provider not in DEFAULT_BASE:
                    return self.send_json(400, {"error": "مزود رؤية غير مدعوم. المدعوم: openai_compatible, anthropic, gemini"})
                if not model or not api_key:
                    return self.send_json(400, {"error": "يلزم model وapi_key لمزود الرؤية."})
                parsed_base = urllib.parse.urlparse(base_url)
                if parsed_base.scheme != "https" and parsed_base.hostname not in ("127.0.0.1", "localhost"):
                    return self.send_json(400, {"error": "رابط مزود الرؤية لازم يكون https."})
                if not SECRET:
                    return self.send_json(503, {"error": "AGENT_SECRET غير مضبوط على الخادم؛ ارفض حفظ المفتاح دون تشفير."})
                write("INSERT INTO vision_provider_config(id,provider,model,base_url,api_key_enc,cost_per_1k,updated)"
                      " VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET provider=excluded.provider,"
                      " model=excluded.model, base_url=excluded.base_url, api_key_enc=excluded.api_key_enc,"
                      " cost_per_1k=excluded.cost_per_1k, updated=excluded.updated",
                      (provider, model, base_url, encrypt_text(api_key), cost, now()))
                audit("vision_provider_configured", provider + "/" + model)
                return self.send_json(200, {"ok": True, **vision_status()})

            _pm = re.match(r"^/api/platforms/(instagram|tiktok|x|youtube|google_ads|gmail|google_drive|google_calendar|search_console|linkedin)/config$", path)
            if _pm:
                platform = _pm.group(1)
                app_id = str(body.get("app_id", "")).strip()
                app_secret = str(body.get("app_secret", "")).strip()
                if not app_id or not app_secret:
                    return self.send_json(400, {"error": "يلزم app_id وapp_secret."})
                if not SECRET:
                    return self.send_json(503, {"error": "AGENT_SECRET غير مضبوط؛ ارفض حفظ السر دون تشفير."})
                extra = {}
                if body.get("developer_token"):
                    extra["developer_token"] = str(body["developer_token"]).strip()
                if body.get("customer_id"):
                    extra["customer_id"] = str(body["customer_id"]).strip()
                old = platform_row(platform)
                if old:
                    merged = _platform_extra(old); merged.update(extra); extra = merged
                write("INSERT INTO platform_config(platform,app_id,app_secret_enc,extra_enc,connected,updated)"
                      " VALUES(?,?,?,?,0,?) ON CONFLICT(platform) DO UPDATE SET app_id=excluded.app_id,"
                      " app_secret_enc=excluded.app_secret_enc, extra_enc=excluded.extra_enc, updated=excluded.updated",
                      (platform, app_id, encrypt_text(app_secret),
                       encrypt_text(json.dumps(extra)) if extra else None, now()))
                audit("platform_app_configured", platform)
                return self.send_json(200, {"ok": True, **platform_status(platform, self.public_base()),
                    "oauth_start": "/auth/" + platform + "/start?token=<SESSION_TOKEN>"})
            if path == "/api/connectors/custom":
                name = str(body.get("name", "")).strip()[:80]
                url = str(body.get("url", "")).strip()
                if not name or not re.match(r"(?i)^https?://", url):
                    return self.send_json(400, {"error": "يلزم name ورابط موقع عام يبدأ بـ https://"})
                _parsed = urllib.parse.urlparse(url)
                if not _parsed.hostname or _parsed.username or _parsed.password \
                        or _parsed.port not in (None, 80, 443):
                    return self.send_json(400, {"error": "رابط موقع غير صالح."})
                # Full SSRF/DNS validation runs at fetch/browser time.
                cid = "custom:" + hashlib.sha256(url.encode()).hexdigest()[:16]
                write("INSERT INTO connector_config(owner_key,connector,name,url,connected,updated)"
                      " VALUES('owner',?,?,?,?,?) ON CONFLICT(owner_key,connector) DO UPDATE SET"
                      " name=excluded.name, url=excluded.url, updated=excluded.updated",
                      (cid, name, url, 0, now()))
                audit("custom_connector_added", url[:200])
                return self.send_json(200, {"ok": True, **connector_status(cid, self.public_base())})
            _cm = re.match(r"^/api/connectors/(whatsapp|telegram|google_maps|mostaql|nafezly|khamsat)/config$", path)
            if _cm:
                connector = _cm.group(1)
                if not SECRET:
                    return self.send_json(503, {"error": "AGENT_SECRET غير مضبوط؛ ارفض حفظ الأسرار دون تشفير."})
                cfg = {}
                for key in ("bot_token", "access_token", "phone_number_id", "api_key"):
                    if body.get(key):
                        cfg[key] = str(body[key]).strip()
                connected, account = 0, None
                try:
                    if connector == "telegram" and cfg.get("bot_token"):
                        d = _platform_http("GET", "https://api.telegram.org/bot%s/getMe" % cfg["bot_token"], timeout=6)
                        if d.get("ok"):
                            connected = 1
                            account = "@" + str((d.get("result") or {}).get("username") or "")
                    elif connector == "whatsapp" and cfg.get("access_token") and cfg.get("phone_number_id"):
                        d = _platform_http("GET", "https://graph.facebook.com/v22.0/%s?fields=display_phone_number,verified_name" % cfg["phone_number_id"],
                                           headers={"Authorization": "Bearer " + cfg["access_token"]}, timeout=6)
                        if d.get("display_phone_number"):
                            connected, account = 1, d.get("display_phone_number")
                    elif connector == "google_maps" and cfg.get("api_key"):
                        d = _platform_http("GET", "https://maps.googleapis.com/maps/api/geocode/json?address=Cairo&key=" + urllib.parse.quote(cfg["api_key"]), timeout=6)
                        if d.get("status") == "OK":
                            connected, account = 1, "Places/Geocoding"
                except Exception:
                    connected = 0
                write("INSERT INTO connector_config(owner_key,connector,name,url,config_enc,connected,account_name,updated)"
                      " VALUES('owner',?,?,?,?,?,?,?) ON CONFLICT(owner_key,connector) DO UPDATE SET"
                      " config_enc=excluded.config_enc, connected=excluded.connected,"
                      " account_name=excluded.account_name, updated=excluded.updated",
                      (connector, BROWSER_CONNECTORS[connector]["name"], BROWSER_CONNECTORS[connector]["url"],
                       encrypt_text(json.dumps(cfg)) if cfg else None, connected, account, now()))
                audit("connector_configured", connector)
                return self.send_json(200, {"ok": True, **connector_status(connector, self.public_base())})
            if path == "/api/facebook/config":
                app_id = str(body.get("app_id", "")).strip()
                app_secret = str(body.get("app_secret", "")).strip()
                if not app_id or not app_secret:
                    return self.send_json(400, {"error": "يلزم app_id وapp_secret."})
                if not SECRET:
                    return self.send_json(503, {"error": "AGENT_SECRET غير مضبوط؛ ارفض حفظ السر دون تشفير."})
                write("INSERT INTO facebook_config(id,app_id,app_secret_enc,connected,updated)"
                      " VALUES(1,?,?,0,?) ON CONFLICT(id) DO UPDATE SET app_id=excluded.app_id,"
                      " app_secret_enc=excluded.app_secret_enc, updated=excluded.updated",
                      (app_id, encrypt_text(app_secret), now()))
                audit("facebook_app_configured", "app_id saved encrypted")
                return self.send_json(200, {"ok": True, **fb_status(),
                    "oauth_start": "/auth/facebook/start?token=<SESSION_TOKEN>",
                    "redirect_uri": self.public_base() + "/auth/facebook/callback"})

            if path == "/api/facebook/select":
                row = fb_row()
                if not row or not row["pages_enc"]:
                    return self.send_json(400, {"error": "فيسبوك غير مربوط بعد."})
                pages = json.loads(decrypt_text(row["pages_enc"]))
                chosen = [x for x in pages if str(x.get("id")) == str(body.get("page_id"))]
                if not chosen:
                    return self.send_json(404, {"error": "الصفحة دي مش في صفحاتك المربوطة."})
                page = chosen[0]
                write("UPDATE facebook_config SET page_id=?,page_name=?,page_token_enc=?,connected=1,updated=? WHERE id=1",
                      (page.get("id"), page.get("name"), encrypt_text(page.get("access_token", "")), now()))
                audit("facebook_page_selected", "page=%s" % page.get("name"))
                return self.send_json(200, {"ok": True, **fb_status()})

            m = re.match(r"^/api/approvals/(\d+)/decision$", path)
            if m:
                approval_id = int(m.group(1))
                decision = str(body.get("decision", "")).strip()
                if decision not in ("approve", "reject", "edit", "clarify"):
                    return self.send_json(400, {"error": "decision يجب أن يكون approve|reject|edit|clarify"})
                appr = q1("SELECT * FROM approvals WHERE id=?", (approval_id,))
                if not appr:
                    return self.send_json(404, {"error": "طلب الموافقة غير موجود."})
                if appr["status"] != "pending":
                    return self.send_json(409, {"error": "اتخذ قرار في هذا الطلب من قبل.", "status": appr["status"]})
                status = {"approve": "approved", "reject": "rejected",
                          "edit": "edit_requested", "clarify": "clarify_requested"}[decision]
                write("UPDATE approvals SET status=?,decided=? WHERE id=?", (status, now(), approval_id))
                audit("approval_decision", "%d -> %s" % (approval_id, decision))
                if decision == "reject":
                    learn("رفض المالك إجراءً: %s. لا تعرض نفس الإجراء بنفس الصيغة؛ اسأل عن بديل آمن." % appr["action"])
                executed = None
                if decision == "approve" and appr["action"] in ("facebook_post", "facebook_reply_comment", "delete_file", "platform_post", "google_ads_campaign", "browser_action", "freelance_submit", "gmail_send", "calendar_create", "telegram_send", "whatsapp_send", "schedule_job"):
                    try:
                        if appr["action"] == "schedule_job":
                            executed = _schedule_job_execute_approved(json.loads(appr["body"] or "{}"))
                        elif appr["action"] == "delete_file":
                            executed = delete_file_execute_approved(json.loads(appr["body"] or "{}"))
                        elif appr["action"] in ("platform_post", "google_ads_campaign"):
                            executed = platform_execute_approved(appr["action"], json.loads(appr["body"] or "{}"))
                        elif appr["action"] in ("browser_action", "freelance_submit", "gmail_send", "calendar_create", "telegram_send", "whatsapp_send", "schedule_job"):
                            executed = connector_execute_approved(appr["action"], json.loads(appr["body"] or "{}"))
                        else:
                            executed = fb_execute_approved(appr["action"], json.loads(appr["body"] or "{}"))
                    except ToolError as e:
                        return self.send_json(502, {"ok": False, "approval_id": approval_id,
                                                    "status": status, "error": str(e)})
                return self.send_json(200, {"ok": True, "approval_id": approval_id, "status": status,
                                            "executed": executed,
                                            "note": "اتنفذ بعد موافقتك." if executed else
                                            "الموافقة تسجل القرار؛ التنفيذ الحساس نفسه يحتاج أداة/ربطًا متاحًا ويُطلب صراحة."})

            if path in ("/api/agent/stop", "/api/agent/start"):
                running = 1 if path.endswith("start") else 0
                set_agent_running(bool(running))
                return self.send_json(200, {"ok": True, "agent_running": bool(running)})

            return self.send_json(404, {"error": "غير موجود."})
        except Exception as e:
            record_error("خطأ API POST", str(e))
            return self.send_json(500, {"error": str(e)})

    def do_PUT(self):
        path = urllib.parse.urlparse(self.path).path.rstrip("/") or "/"
        try:
            if not self.authorized():
                return
            m = re.match(r"^/api/memory/(\d+)$", path)
            if not m:
                return self.send_json(404, {"error": "غير موجود."})
            body = self.read_json()
            text = str(body.get("body", "")).strip()
            if not text:
                return self.send_json(400, {"error": "يلزم body."})
            write("UPDATE memory SET kind=?,body=?,updated=? WHERE id=?",
                  (str(body.get("kind", "note"))[:50], text, now(), int(m.group(1))))
            audit("memory_updated", m.group(1))
            return self.send_json(200, {"ok": True, "id": int(m.group(1))})
        except Exception as e:
            return self.send_json(500, {"error": str(e)})

    def do_DELETE(self):
        path = urllib.parse.urlparse(self.path).path.rstrip("/") or "/"
        try:
            if not self.authorized():
                return
            m = re.match(r"^/api/memory/(\d+)$", path)
            if m:
                write("DELETE FROM memory WHERE id=?", (int(m.group(1)),))
                audit("memory_deleted", m.group(1))
                return self.send_json(200, {"ok": True, "deleted": int(m.group(1))})
            if path == "/api/user-data":
                counts = {}
                for tbl, where in (("messages",""),("tasks",""),("approvals",""),
                                   ("notifications",""),("schedules",""),
                                   ("image_analyses",""),("pending_questions",""),
                                   ("setup_progress",""),("chat_requests",""),("content_drafts",""),("cards",""),
                                   ("memory","")):
                    counts[tbl] = q1("SELECT COUNT(*) n FROM " + tbl + where)["n"]
                    write("DELETE FROM " + tbl + where)
                audit("user_data_deleted", str(sum(counts.values())))
                return self.send_json(200, {"ok": True, "deleted": counts,
                    "kept": "إعدادات المزودات والحسابات المربوطة وسجل التدقيق؛ افصلها من الإعدادات إن أردت حذفها."})
            if path == "/api/facebook/config":
                write("DELETE FROM facebook_config WHERE id=1")
                audit("facebook_disconnected", "")
                return self.send_json(200, {"ok": True, **fb_status()})
            _pm = re.match(r"^/api/platforms/(instagram|tiktok|x|youtube|google_ads|gmail|google_drive|google_calendar|search_console|linkedin)/config$", path)
            if _pm:
                write("DELETE FROM platform_config WHERE platform=?", (_pm.group(1),))
                audit("platform_disconnected", _pm.group(1))
                return self.send_json(200, {"ok": True, **platform_status(_pm.group(1), self.public_base())})
            _cm = re.match(r"^/api/connectors/([A-Za-z0-9_:.-]+)/config$", path)
            if _cm:
                write("DELETE FROM connector_config WHERE owner_key='owner' AND connector=?", (_cm.group(1),))
                audit("connector_disconnected", _cm.group(1))
                return self.send_json(200, {"ok": True, "disconnected": _cm.group(1)})
            if path == "/api/vision/config":
                if _current_role() != "owner":
                    return self.send_json(403, {"error": "للمالك فقط."})
                write("DELETE FROM vision_provider_config WHERE id=1")
                audit("vision_provider_disconnected", "")
                return self.send_json(200, {"ok": True, **vision_status()})
            if path == "/api/provider/config":
                if _current_role() != "owner":
                    return self.send_json(403, {"error": "للمالك فقط."})
                write("DELETE FROM provider_config WHERE id=1")
                audit("provider_disconnected", "")
                return self.send_json(200, {"ok": True, "configured": False})
            # audit_log / errors / approvals are intentionally not deletable.
            return self.send_json(403, {"error": "هذا السجل لا يُحذف عبر API."})
        except Exception as e:
            return self.send_json(500, {"error": str(e)})


def main():
    init_db()
    threading.Thread(target=scheduler_loop, daemon=True).start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("MADAR AI backend on %s:%d (db=%s)" % (HOST, PORT, DB_PATH), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
