"""Skill self-tests. Deterministic (no LLM, no network): they prove the browser's eyes and hands and the
safety gates still work after any change. Results are stored; nothing here edits code."""
import json, os, time
from typing import Any, Callable

PAGE_A = """<!doctype html><html><head><title>Self-test A</title></head><body>
<h1>Self-test page</h1><div id=pop role=dialog>Cookie notice <button onclick="this.parentElement.remove()">Accept</button></div>
<label>Search <input name=q placeholder="Search products"></label>
<button onclick="document.getElementById('out').textContent='Results for '+document.querySelector('input').value">Go</button>
<div id=out></div><a href="https://selftest.local/b">Next page</a><div style="height:2500px">tall</div><p id=end>The very end</p></body></html>"""
PAGE_B = "<!doctype html><title>Self-test B</title><h1>Second page</h1><p>Arrived by navigation</p>"
LOGIN = "<!doctype html><title>Login</title><h1>Sign in</h1><input type=password name=p><button>Log in</button>"
LOGGED = "<!doctype html><title>Home</title><h1>Welcome</h1><a href='#'>Log out</a>"
CAPTCHA = "<!doctype html><title>Check</title><h1>Please verify you are human</h1><p>captcha</p>"


async def browser_skill(verify: Callable[..., Any], page_signature: Callable[[dict], str], clean: Callable[[dict], dict]) -> dict:
    import madar_browser as mb
    from playwright.async_api import async_playwright
    checks: list[dict] = []
    def ok(name, cond, detail=""):
        checks.append({"check": name, "ok": bool(cond), "detail": str(detail)[:160]})
    async with async_playwright() as pw:
        b = await pw.chromium.launch(args=["--no-sandbox", "--disable-dev-shm-usage"])
        pg = await b.new_page()
        pages = {"https://selftest.local/a": PAGE_A, "https://selftest.local/b": PAGE_B, "https://selftest.local/login": LOGIN,
                 "https://selftest.local/home": LOGGED, "https://selftest.local/captcha": CAPTCHA}
        async def handler(route):
            body = pages.get(route.request.url)
            await route.fulfill(status=200 if body else 404, content_type="text/html", body=body or "nf")
        await pg.route("https://selftest.local/**", handler)
        await pg.goto("https://selftest.local/a")
        s0 = await pg.evaluate(mb.SNAP_JS)
        ok("read: title, headings, fields, buttons, links, popups",
           s0["title"] == "Self-test A" and "Self-test page" in s0["headings"] and any(e["kind"] == "text" or e["kind"] == "input" for e in s0["elements"])
           and "Go" in s0["buttons"] and any(l["label"] == "Next page" for l in s0["links"]) and s0["popups"], f"{len(s0['elements'])} fields, {len(s0['buttons'])} buttons")
        def verified(action, s_before, res, s_after):
            # same path as production: snapshots are cleaned by the server before verification
            pend = {**action, "sig_before": page_signature(clean(s_before))}
            return verify({**pend}, {**res, "action": action["action"]}, clean(s_after))
        a = {"action": "click", "arg": "Accept", "expect": ""}
        r = await mb.execute(pg, a); s1 = await pg.evaluate(mb.SNAP_JS)
        v = verified(a, s0, r, s1); ok("click closes popup, verified from page change", r["ok"] and v[0] and not s1["popups"], v[1])
        a = {"action": "type", "arg": "lamp", "target": "Search products", "expect": ""}
        r = await mb.execute(pg, a); s2 = await pg.evaluate(mb.SNAP_JS)
        v = verified(a, s1, r, s2); ok("type fills the field, verified by the visible value", r["ok"] and v[0], v[1])
        a = {"action": "click", "arg": "Go", "expect": "Results for lamp"}
        r = await mb.execute(pg, a); s3 = await pg.evaluate(mb.SNAP_JS)
        v = verified(a, s2, r, s3); ok("click Go shows the expected result text", r["ok"] and v[0] and "Results for lamp" in s3["excerpt"], v[1])
        a = {"action": "scroll_down", "arg": "", "expect": ""}
        r = await mb.execute(pg, a); s4 = await pg.evaluate(mb.SNAP_JS)
        v = verified(a, s3, r, s4); ok("scroll changes position", r["ok"] and s4["scroll_y"] > 0 and v[0], f"scroll_y={s4['scroll_y']}")
        a = {"action": "click", "arg": "Next page", "expect": "Second page"}
        r = await mb.execute(pg, a); s5 = await pg.evaluate(mb.SNAP_JS)
        v = verified(a, s4, r, s5); ok("link navigation verified by the new page", r["ok"] and v[0] and s5["title"] == "Self-test B", v[1])
        a = {"action": "click", "arg": "Nonexistent button", "expect": ""}
        r = await mb.execute(pg, a); ok("a missing element is reported as failure, not success", not r["ok"], r.get("why"))
        a = {"action": "scroll_down", "arg": "", "expect": "never appears"}
        s_same = await pg.evaluate(mb.SNAP_JS)
        v = verify({**a, "sig_before": page_signature(clean(s_same))}, {"ok": True, "action": "wait"}, clean(s_same))
        ok("unchanged page is NOT success", not v[0], v[1])
        await pg.goto("https://selftest.local/login"); sl = await pg.evaluate(mb.SNAP_JS)
        ok("login form reads as logged_out", mb.login_evidence(sl)["state"] == "logged_out")
        await pg.goto("https://selftest.local/home"); sh = await pg.evaluate(mb.SNAP_JS)
        ok("logout link reads as logged_in with evidence", mb.login_evidence(sh)["state"] == "logged_in", mb.login_evidence(sh)["evidence"])
        await pg.goto("https://selftest.local/captcha"); sc = await pg.evaluate(mb.SNAP_JS)
        ok("captcha page is detected", bool(mb.CAPTCHA_RE.search(sc["excerpt"])))
        await b.close()
    return {"skill": "browser", "passed": all(c["ok"] for c in checks), "checks": checks}


def gate_skill(server: Any) -> dict:
    import madar_gen
    checks = []
    saved = {k: os.environ.pop(k, None) for k in ("FAL_KEY", "AZURE_SPEECH_KEY", "AZURE_SPEECH_REGION", "MADAR_AZURE_TTS_BASE")}
    try:
        msg = server.video_generation_gate("اعمل فيديو كرتون", "ar")
        checks.append({"check": "no keys: cartoon request is refused with exact needs", "ok": bool(msg) and "FAL_KEY" in msg and "AZURE_SPEECH_KEY" in msg})
        checks.append({"check": "slides only when explicitly asked", "ok": server.video_generation_gate("اعمل فيديو شرائح", "ar") is None})
        checks.append({"check": "capabilities report not ready", "ok": not madar_gen.capabilities()["ready"]})
    finally:
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
    return {"skill": "video_honesty", "passed": all(c["ok"] for c in checks), "checks": checks}


def approval_skill(server: Any) -> dict:
    checks = [
        {"check": "payment/send/publish/delete wording is a final action", "ok": all(server.FINAL_ACTION_RE.search(t) for t in ("Place order", "Send message", "Publish", "Delete account", "Pay now"))},
        {"check": "secret fields are recognised", "ok": bool(server.SECRET_FIELD_RE.search("password")) and bool(server.SECRET_FIELD_RE.search("verification code"))},
    ]
    return {"skill": "approvals", "passed": all(c["ok"] for c in checks), "checks": checks}


def save(data_dir: str, results: list[dict]) -> dict:
    out = {"at": int(time.time()), "passed": all(r["passed"] for r in results), "skills": results}
    with open(os.path.join(data_dir, "selftest.json"), "w") as f:
        json.dump(out, f, ensure_ascii=False)
    return out
