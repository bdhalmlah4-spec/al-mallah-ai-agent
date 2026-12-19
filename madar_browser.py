"""Server-side live browser: ONE real Chromium session per user.

The agent brain (server.browser_step) decides; this module executes in the real
page, reports the fresh snapshot back, and keeps the only status the app shows.
Every status field comes from the page or from a verified step, never from a claim.
"""
import asyncio, os, re, time
from typing import Any, Awaitable, Callable, Optional

SNAP_JS = """() => {
  const vis = e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e); return r.width>0 && r.height>0 && s.visibility!=='hidden' && s.display!=='none'; };
  const txt = e => (e.innerText || e.value || e.getAttribute('aria-label') || e.alt || '').trim().replace(/\\s+/g,' ');
  const els = [...document.querySelectorAll('input,textarea,select')].filter(vis).slice(0,60).map(e => ({kind: e.type||e.tagName.toLowerCase(),
     label: (e.labels&&e.labels[0]?e.labels[0].innerText:'').trim() || e.getAttribute('aria-label') || e.name || '', placeholder: e.placeholder||'', value: /pass|otp|code|card/i.test(e.type+e.name+(e.autocomplete||'')) ? '' : (e.value||'')}));
  return {url: location.href, title: document.title, excerpt: (document.body?document.body.innerText:'').slice(0,6000),
    links: [...document.querySelectorAll('a')].filter(vis).slice(0,80).map(a => ({label: txt(a).slice(0,100), href: a.href})).filter(l=>l.label),
    elements: els,
    buttons: [...document.querySelectorAll('button,[role=button],input[type=submit]')].filter(vis).slice(0,50).map(txt).filter(Boolean),
    headings: [...document.querySelectorAll('h1,h2,h3')].filter(vis).slice(0,30).map(txt),
    images: [...document.querySelectorAll('img')].filter(vis).slice(0,20).map(i => i.alt||i.src),
    forms: [...document.querySelectorAll('form')].filter(vis).slice(0,10).map(f => txt(f).slice(0,100)),
    popups: [...document.querySelectorAll('[role=dialog],dialog[open],.modal')].filter(vis).slice(0,5).map(txt),
    scroll_y: Math.round(scrollY), page_height: document.documentElement.scrollHeight};
}"""

CAPTCHA_RE = re.compile(r"captcha|are you a (robot|human)|verify (that )?you('| a)re (a )?human|unusual traffic|not a robot|سلوك غير معتاد|لست روبوت|اثبت أنك", re.I)
LOGOUT_RE = re.compile(r"log ?out|sign ?out|تسجيل الخروج|تسجيل خروج", re.I)
LOGIN_RE = re.compile(r"log ?in|sign ?in|تسجيل الدخول|دخول", re.I)


def login_evidence(snap: dict) -> dict:
    """Account state only from what the page shows."""
    labels = list(snap.get("buttons", [])) + [l.get("label", "") for l in snap.get("links", [])]
    has_pw = any(e.get("kind") == "password" for e in snap.get("elements", []))
    out = [x for x in labels if LOGOUT_RE.search(x or "")]
    if out and not has_pw:
        return {"state": "logged_in", "evidence": f"page shows «{out[0][:40]}»"}
    if has_pw or any(LOGIN_RE.fullmatch((x or "").strip()) for x in labels):
        return {"state": "logged_out", "evidence": "page shows a login form or login button"}
    return {"state": "unknown", "evidence": "the page shows nothing that proves either way"}


async def execute(page, act: dict) -> dict:
    a, arg, target = act["action"], act.get("arg", ""), act.get("target", "")
    try:
        if a == "click":
            for loc in (page.get_by_role("button", name=arg, exact=True), page.get_by_role("link", name=arg, exact=True),
                        page.get_by_role("button", name=arg), page.get_by_role("link", name=arg), page.get_by_text(arg)):
                if await loc.count():
                    await loc.first.click(timeout=5000)
                    break
            else:
                raise RuntimeError(f"no visible element labelled {arg}")
        elif a == "type":
            loc = page.get_by_label(target) if target else page.locator("input:visible").first
            if target and await loc.count() == 0:
                loc = page.get_by_placeholder(target)
            if await loc.count() == 0:
                loc = page.locator("input:visible, textarea:visible").first
            await loc.first.fill(arg, timeout=5000)
            if re.search(r"search|بحث|q\b", target or "", re.I):
                await loc.first.press("Enter")
        elif a == "select":
            await page.get_by_text(arg).first.click(timeout=5000)
        elif a == "scroll_down":
            await page.mouse.wheel(0, 900)
        elif a == "scroll_up":
            await page.mouse.wheel(0, -900)
        elif a == "navigate":
            if not re.match(r"https?://", arg):
                arg = "https://" + arg
            await page.goto(arg, timeout=20000, wait_until="domcontentloaded")
        elif a == "back":
            await page.go_back()
        await page.wait_for_timeout(700)
        try:
            await page.wait_for_load_state("domcontentloaded", timeout=4000)
        except Exception:
            pass
        return {"ok": True}
    except Exception as exc:
        return {"ok": False, "why": str(exc).splitlines()[0][:160]}


class Session:
    def __init__(self, user_id: str, state_dir: str):
        self.user_id = user_id
        self.state_path = os.path.join(state_dir, f"bs_{user_id}.json")
        self.pw = self.browser = self.ctx = self.page = None
        self.status = "idle"
        self.events: list[dict] = []
        self.goal = ""
        self.step = 0
        self.answer = ""
        self.evidence = ""
        self.last_verified: Optional[bool] = None
        self.reason = ""
        self.next_hint = ""
        self.needs_user = ""
        self.account = {"state": "unknown", "evidence": "not read yet"}
        self.task: Optional[asyncio.Task] = None
        self.resume = asyncio.Event()
        self.resume.set()
        self.stop_flag = False
        self.manual = False
        self.after_manual = False
        self.shot: Optional[bytes] = None
        self.shot_at = 0.0
        self.opened_at = 0.0

    def log(self, kind: str, text: str):
        self.events.append({"t": round(time.time(), 1), "kind": kind, "text": text[:300]})
        del self.events[:-80]

    async def ensure(self):
        if self.page and not self.page.is_closed():
            return
        from playwright.async_api import async_playwright
        if not self.pw:
            self.pw = await async_playwright().start()
        if not self.browser:
            self.browser = await self.pw.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        kw: dict[str, Any] = {"viewport": {"width": 412, "height": 800}, "locale": "ar-EG"}
        if os.path.exists(self.state_path):
            kw["storage_state"] = self.state_path
        self.ctx = await self.browser.new_context(**kw)
        self.page = await self.ctx.new_page()
        self.opened_at = time.time()

    async def save_state(self):
        try:
            await self.ctx.storage_state(path=self.state_path)
            os.chmod(self.state_path, 0o600)
        except Exception:
            pass

    async def screenshot(self) -> Optional[bytes]:
        if not self.page or self.page.is_closed():
            return self.shot
        try:
            self.shot = await self.page.screenshot(type="jpeg", quality=60)
            self.shot_at = time.time()
        except Exception:
            pass
        return self.shot

    async def user_input(self, kind: str, **kw) -> dict:
        """Real input into the SAME page the agent uses. Only while the user has taken over.
        Typed text is never logged: it may be a password or a code."""
        if not self.manual:
            return {"ok": False, "why": "take over control first"}
        if not self.page or self.page.is_closed():
            return {"ok": False, "why": "no browser page is open"}
        try:
            if kind == "click":
                await self.page.mouse.click(float(kw["x"]), float(kw["y"]))
            elif kind == "type":
                await self.page.keyboard.type(str(kw.get("text", ""))[:500], delay=20)
            elif kind == "key":
                await self.page.keyboard.press(str(kw.get("key", "Enter"))[:30])
            elif kind == "scroll":
                await self.page.mouse.wheel(0, float(kw.get("dy", 400)))
            else:
                return {"ok": False, "why": "unknown input"}
            await self.page.wait_for_timeout(300)
            self.log("manual", f"you did: {kind}")  # no content
            await self.screenshot()
            return {"ok": True}
        except Exception as exc:
            return {"ok": False, "why": str(exc).splitlines()[0][:120]}

    def takeover(self):
        self.manual = True
        self.resume.clear()
        self.status = "manual"
        self.log("takeover", "you took control; the agent is paused and keeps the session")

    def handback(self):
        self.manual = False
        self.after_manual = True
        self.resume.set()
        self.status = "running"
        self.log("handback", "control returned to the agent; it re-reads the page before continuing")

    async def read_account(self) -> dict:
        """Fresh read of the current page for login evidence (does not act)."""
        try:
            if self.page and not self.page.is_closed():
                snap = await self.page.evaluate(SNAP_JS)
                self.account = login_evidence(snap)
        except Exception:
            pass
        return self.account

    async def view(self) -> dict:
        """The one status the app shows. Page facts are read live from the real page."""
        live = bool(self.page and not self.page.is_closed())
        url = title = ""
        if live:
            try:
                url, title = self.page.url, await self.page.title()
            except Exception:
                live = False
        return {"session_open": live, "status": self.status, "goal": self.goal, "step": self.step, "url": url, "title": title,
                "reason": self.reason, "next": self.next_hint, "last_step_verified": self.last_verified,
                "evidence": self.evidence, "answer": self.answer, "needs_user": self.needs_user,
                "account": self.account, "manual": self.manual, "events": self.events[-15:], "screenshot_age_s": round(time.time() - self.shot_at, 1) if self.shot_at else None}

    async def close(self):
        self.stop_flag = True
        self.resume.set()
        try:
            if self.ctx:
                await self.save_state()
            if self.browser:
                await self.browser.close()
            if self.pw:
                await self.pw.stop()
        except Exception:
            pass
        self.pw = self.browser = self.ctx = self.page = None
        self.status = "idle"


StepFn = Callable[[dict], Awaitable[dict]]


async def run_goal(sess: Session, step_fn: StepFn, goal: str, start_url: str, conv_id: str,
                   approval_getter: Callable[[], Optional[str]], max_calls: int = 30):
    sess.goal, sess.step, sess.answer, sess.evidence, sess.needs_user = goal, 0, "", "", ""
    sess.stop_flag = False
    sess.manual = False
    sess.status = "opening"
    try:
        await sess.ensure()
        sess.log("open", f"opening {start_url}")
        await sess.page.goto(start_url, timeout=25000, wait_until="domcontentloaded")
        await sess.page.wait_for_timeout(800)
        await sess.screenshot()
        sess.status = "running"
        last = None
        first = True
        approval_id = None
        for _ in range(max_calls):
            await sess.resume.wait()
            if sess.stop_flag:
                sess.status, sess.reason = "stopped", "stopped by you"
                sess.log("stop", "stopped by the user")
                break
            snap = await sess.page.evaluate(SNAP_JS)
            prev_acc = sess.account.get("state")
            sess.account = login_evidence(snap)
            if prev_acc == "logged_in" and sess.account["state"] == "logged_out":
                sess.log("session_expired", "the page now shows a login form: the login session ended")
            if CAPTCHA_RE.search((snap.get("excerpt") or "")[:3000] + " " + (snap.get("title") or "")):
                sess.status = "needs_user"
                sess.needs_user = "the site shows a human-verification check (CAPTCHA). Take over, solve it yourself, then hand back."
                sess.log("captcha", sess.needs_user)
                sess.manual = True
                sess.resume.clear()
                await sess.screenshot()
                await sess.resume.wait()
                sess.needs_user = ""
                last = {"ok": False, "why": "a human check was shown and the user handled it; page re-read", "action": (last or {}).get("action", "wait")} if last else None
                continue
            if sess.after_manual:
                sess.after_manual = False
                if last:
                    last = {"ok": False, "why": "the user intervened manually; the page was re-read", "action": last.get("action")}
            body = {"conversation_id": conv_id, "card_id": "live_session", "snapshot": snap, "last_action": last}
            if first:
                body["goal"] = goal
                first = False
            if approval_id:
                body["approval_id"] = approval_id
            d = await step_fn(body)
            st = d.get("status")
            sess.step = d.get("step", sess.step)
            sess.reason = str(d.get("reason") or "")[:300]
            if d.get("verified_previous") is not None:
                sess.last_verified = d.get("verified_previous")
                sess.log("verify", f"previous step {'verified' if d['verified_previous'] else 'NOT verified'}: {d.get('previous_evidence') or ''}")
            if st == "done":
                sess.status, sess.answer, sess.evidence = "done", d.get("answer", ""), d.get("evidence", "")
                sess.log("done", sess.evidence)
                break
            if st in ("stopped", "needs_user", "error"):
                sess.status = st
                sess.needs_user = sess.reason if st == "needs_user" else ""
                sess.log(st, sess.reason)
                break
            if st == "needs_approval":
                sess.status = "needs_approval"
                sess.log("approval", sess.reason)
                aid = d.get("approval_id")
                for _w in range(180):  # wait up to 15 min for the user's decision
                    if sess.stop_flag:
                        break
                    ok = approval_getter()
                    if ok in ("executed", "rejected"):
                        break
                    await asyncio.sleep(5)
                approval_id, last = aid, None
                sess.status = "running"
                continue
            act = d.get("action") or {}
            sess.next_hint = f"{act.get('action', '')} {act.get('arg', '')}".strip()
            sess.log("act", f"{sess.next_hint} ({sess.reason[:120]})")
            res = await execute(sess.page, act)
            last = {**res, "action": act.get("action")}
            await sess.screenshot()
        else:
            sess.status, sess.reason = "stopped", "call limit reached"
        await sess.save_state()
        if sess.status in ("stopped", "error", "needs_user"):
            log_failure(os.path.dirname(sess.state_path), {"kind": "browser", "goal": sess.goal[:200], "status": sess.status,
                        "reason": sess.reason[:300], "url": sess.page.url[:200] if sess.page else "", "step": sess.step})
    except Exception as exc:
        sess.status, sess.reason = "error", f"{type(exc).__name__}: {str(exc)[:200]}"
        sess.log("error", sess.reason)


def log_failure(data_dir: str, entry: dict) -> None:
    """Append-only failure log used for the lessons report. Never edits code."""
    import json
    try:
        with open(os.path.join(data_dir, "failures.jsonl"), "a") as f:
            f.write(json.dumps({"t": int(time.time()), **entry}, ensure_ascii=False) + "\n")
    except Exception:
        pass
