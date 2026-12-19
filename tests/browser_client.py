"""Reference client for /api/browser/step: a real headless Chromium that executes ONE action at a time,
then posts the fresh page snapshot. This is what the mobile app's browser card must do."""
import json, sys
from playwright.sync_api import sync_playwright
from common import Client

SNAP_JS = """() => {
  const vis = e => { const r = e.getBoundingClientRect(); const s = getComputedStyle(e); return r.width>0 && r.height>0 && s.visibility!=='hidden' && s.display!=='none'; };
  const txt = e => (e.innerText || e.value || e.getAttribute('aria-label') || e.alt || '').trim().replace(/\\s+/g,' ');
  const els = [...document.querySelectorAll('input,textarea,select')].filter(vis).map(e => ({kind: e.type||e.tagName.toLowerCase(),
     label: (e.labels&&e.labels[0]?e.labels[0].innerText:'').trim() || e.getAttribute('aria-label') || e.name || '', placeholder: e.placeholder||'', value: e.type==='password' ? '' : (e.value||'')}));
  return {url: location.href, title: document.title, excerpt: document.body.innerText.slice(0,6000),
    links: [...document.querySelectorAll('a')].filter(vis).map(a => ({label: txt(a), href: a.href})).filter(l=>l.label),
    elements: els,
    buttons: [...document.querySelectorAll('button,[role=button],input[type=submit]')].filter(vis).map(txt).filter(Boolean),
    headings: [...document.querySelectorAll('h1,h2,h3')].filter(vis).map(txt),
    images: [...document.querySelectorAll('img')].filter(vis).map(i => i.alt||i.src),
    forms: [...document.querySelectorAll('form')].filter(vis).map(f => txt(f).slice(0,100)),
    popups: [...document.querySelectorAll('[role=dialog],dialog[open],.modal')].filter(vis).map(txt),
    scroll_y: Math.round(scrollY), page_height: document.documentElement.scrollHeight};
}"""


def execute(page, act):
    a, arg, target = act["action"], act.get("arg", ""), act.get("target", "")
    try:
        if a == "click":
            for loc in (page.get_by_role("button", name=arg, exact=True), page.get_by_role("link", name=arg, exact=True),
                        page.get_by_role("button", name=arg), page.get_by_role("link", name=arg), page.get_by_text(arg)):
                if loc.count():
                    loc.first.click(timeout=4000)
                    break
            else:
                raise RuntimeError(f"no visible element labelled {arg}")
        elif a == "type":
            loc = page.get_by_label(target) if target else page.locator("input:visible").first
            if target and loc.count() == 0:
                loc = page.get_by_placeholder(target)
            if loc.count() == 0:
                loc = page.locator("input:visible").first
            loc.first.fill(arg, timeout=4000)
        elif a == "select":
            page.get_by_text(arg).first.click(timeout=4000)
        elif a == "scroll_down":
            page.mouse.wheel(0, 900)
        elif a == "scroll_up":
            page.mouse.wheel(0, -900)
        elif a == "navigate":
            page.goto(arg, timeout=8000)
        elif a == "back":
            page.go_back()
        elif a == "wait":
            pass
        page.wait_for_timeout(500)
        return {"ok": True}
    except Exception as exc:
        return {"ok": False, "why": str(exc).splitlines()[0][:160]}


def run(goal, start_url, approve=None, max_calls=25, headless=True):
    c = Client()
    conv = c.chat("Browser session")["conversation_id"]
    log = []
    with sync_playwright() as p:
        b = p.chromium.launch(args=["--no-sandbox"])
        page = b.new_page()
        page.goto(start_url)
        last = None
        approval_id = None
        for i in range(max_calls):
            snap = page.evaluate(SNAP_JS)
            body = {"conversation_id": conv, "card_id": "card_ref", "snapshot": snap, "last_action": last}
            if i == 0:
                body["goal"] = goal
            if approval_id:
                body["approval_id"] = approval_id
            r = c.http.post("/api/browser/step", json=body)
            d = r.json()
            log.append({"call": i, "http": r.status_code, "status": d.get("status"), "action": d.get("action"),
                        "reason": d.get("reason"), "verified_previous": d.get("verified_previous"),
                        "previous_evidence": d.get("previous_evidence"), "url": d.get("url")})
            print(json.dumps(log[-1], ensure_ascii=False))
            st = d.get("status")
            if st in ("done", "stopped", "needs_user", "error") or r.status_code != 200:
                break
            if st == "needs_approval":
                if approve is None:
                    break
                dec = c.http.post(f"/api/approvals/{d['approval_id']}/decide", json={"decision": "approve" if approve else "reject"})
                print("approval decision", approve, dec.status_code)
                approval_id = d["approval_id"]
                last = None
                continue
            last = {**execute(page, d["action"]), "action": d["action"]["action"]}
        final = page.evaluate(SNAP_JS)
        b.close()
    return c, conv, d, log, final


if __name__ == "__main__":
    goal = sys.argv[1]
    approve = {"yes": True, "no": False}.get(sys.argv[3]) if len(sys.argv) > 3 else None
    c, conv, d, log, final = run(goal, sys.argv[2], approve)
    print("FINAL STATUS:", d.get("status"), "|", (d.get("answer") or d.get("reason") or "")[:300])
    print("FINAL PAGE STATUS TEXT:", [l for l in final["excerpt"].split("\n") if "wishlist" in l.lower() or "order" in l.lower()][:3])
