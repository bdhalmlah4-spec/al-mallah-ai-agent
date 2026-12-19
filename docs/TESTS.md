# MADAR AI brain upgrade: test record

Run against the local server (same code as deployed) with `tests/`. Model: deepseek-flash.

## Passed
- (a) Browser task, planned, executed, verified live (`tests/browser_client.py`, headless Chromium against `tests/site`).
  Goal "accept cookies, search lamp, open Nimbus Desk Lamp, add to wishlist": 5 steps, each verified, done with page quote "Added to wishlist: Nimbus Desk Lamp".
  Final action "place the order": server returned `needs_approval` before clicking; after approval it clicked once and finished quoting "ORDER PLACED".
  Impossible goal ("Gift wrap"): replanned (search, navigate, scroll), stopped at the 15-step limit with an honest report.
- (b) Thinking: bakery comparison request produced a plan, research, verify pass that replaced a non-answer draft, and a full table, recommendation, 14-day plan, risks. The follow-up about day 3 used the earlier context. Arabic (Egyptian) request answered in dialect with a plan.
- (c) Video: vague request got a spec question (no task). After the specs reply, a task rendered a 36.7 s, 540x960, 5-scene video with synthetic voice and generated music; audio mean -18.4 dB, frames checked, mp4 downloaded.
- (d) Background: task queued, client disconnected 120 s, on reconnect `/api/notifications` listed it done and the chat held the cited result.

## Failed / fixed during testing
- Order button clicked twice (fixed with `finals_done`). Reasoning model truncated JSON (raised max_tokens). Analysis requests popped a browser (tool filter). Video render hung (zoompan loop) and audio check misread -0.0 dB (both fixed).

## Not tested / limits
- Real mobile app: not in this repo; eyes and hands proven only with the reference Playwright client. The app must send the new snapshot fields and call `POST /api/browser/step`.
- Push notifications: not implemented server-side; only `/api/notifications` and the chat message.
- Video: motion graphics, espeak-ng synthetic voice, not live footage. Length can exceed the requested 30 s (36.7 s).
- `recent_research` returned 0 results in some runs; the agent disclosed it. Not investigated.
- Google sign-in not re-tested after the changes (needs a real Google token).

## Round 2: live-failure fixes (local results; production results below once deployed)
- Video honesty gate: without FAL_KEY and AZURE_SPEECH_KEY/REGION the app answers in Egyptian Arabic that generation is not connected, lists exactly what to add, queues no task and delivers no media. Slides are made only when the user says "slides", are labelled `production: slides`, and never use the espeak voice. PASSED locally.
- Generation pipeline (`madar_gen.py`): proven ONLY against mock fal/Azure servers (`tests/test_gen_mock.py`): scene clip + voice fitted, concatenated, probed (9.9 s, 540x960, audio present). Real generation quality: NOT TESTED, the owner did not provide keys.
- Player: `/player/{id}` full-screen page with controls, close, download with a visible confirmation, approve/reject; HTTP Range (206) works; download is an attachment; publish is refused before approval (409) and refused after approval because no platform is connected (501). The app must open `player_url` full-screen; the app is not in this repo.
- Live browser: one server-side Chromium session per user (`madar_browser.py`, `/api/browser/live*`). Test on real ar.wikipedia.org: 2 acted steps, answer quoted from the page (10,331,624), screenshot served. Account state is reported only from page evidence (unknown when nothing proves it). TikTok login/publish: NOT TESTED.

### Production results (commit 72f798b9, Railway)
- Browser on ar.wikipedia.org in the server's own Chromium: done, answer quoted from the page. Weakness seen: one typing step was not verified and the agent spent 8 "wait" re-reads before navigating to the search URL; it then completed correctly.
- Video request with no keys: honest not-connected reply, no task, no media. "Slides" request: delivered, labelled slides, no voice. Player page, Range 206, attachment download, review gate (409 before approval), publish 501 after approval: all as designed.
- Background task finished while the client was disconnected for 120 s; listed in /api/notifications.

## Round 3: takeover, viewer, lessons
- Local, real Chromium: CAPTCHA page detected -> status needs_user; reconnect with a new HTTP client saw the same session; manual real input (keys, and a tap sent from the viewer page at x=53,y=125) changed the real page; hand-back made the agent re-read it and finish with the quoted evidence "Secret report: revenue 42 units"; pause and stop worked. Viewer `/browser-view#<token>` verified in a browser: shows URL, title, status, reason, event log, live screenshot, and the five controls.
- Bug found and fixed: the per-user rate limit (30/min) blocked the viewer's polling with 429; live endpoints now have their own limit.
- `/api/agent/lessons` summarises the failure log (suggestions only). Nothing edits production code automatically.
- Not done: embedding the viewer in the chat UI (app not in this repo), real generated video (no keys), TikTok login/publish, automatic skill self-tests beyond the test files here.

### Round 3 production (commit 97f61ea7)
- en.wikipedia.org/wiki/Cairo: pause, takeover, real scroll input, hand-back, then the agent re-read the page, acted and verified, and finished with the answer (9,801,536, from the infobox). Viewer page and lessons endpoint return 200; email login still 200.

## Round 4: skills registry, self-tests, learning loop
- `madar_selftest.py` + `POST /api/agent/skills/selftest`, `GET /api/agent/skills`: 16 deterministic checks (no LLM): read page (title, headings, fields, buttons, links, popups), click, type, scroll, navigate, missing element is a failure, unchanged page is not success, login state from evidence, CAPTCHA detection, video honesty gate, approval wording. All pass locally.
- A self-test bug was found and fixed in the test itself (snapshots must be cleaned like production before verification).
- Browser fix: repeated "could not choose a safe step" no longer loops silently; failed-list is reset after 3 and the task stops honestly after 6.
- `/api/agent/lessons` now returns improvement proposals (status "proposal"); nothing is applied automatically.
- NOT done (blocked, not failing): real video generation and Egyptian voice (owner declined the key form twice), TikTok login/publish (needs the owner's own login via the viewer and an approved posting path), in-chat embedding (app not in this repo).

## Round 5: TikTok official connector (MOCK-ONLY)
- `madar_tiktok.py`: Login Kit OAuth, Content Posting API (creator_info, FILE_UPLOAD init + upload, status fetch), visibility check against `/v2/video/list/`. Endpoints: `/api/tiktok/status|connect|callback`, `/api/media/{id}/publish/confirm|verify`.
- `tests/test_tiktok_mock.py` (11 checks pass) runs against `tests/mock_tiktok.py`. This proves our request flow and gates only: video approval is separate from publish confirmation, default privacy SELF_ONLY, "submitted" is never reported as published, "verified" only if the post id is in the account's own video list.
- NOT TESTED: real TikTok OAuth, upload, publish, visibility. Needs TIKTOK_CLIENT_KEY/SECRET from an approved TikTok app (Content Posting API; unaudited apps can only post private) and the owner's own login. Without keys the endpoints answer 501 with the exact needs.
- Owner declined the key form a 4th time; real video/voice remain untested too.

## Round 6: Universal Connections, image understanding
Target service for local tests is `tests/mock_service.py` (a real HTTP server on localhost, not a third-party service).
`tests/test_connections.py`: 30/30 pass locally: generic templates, discovery from OAuth metadata, wrong key is not "connected",
right key connected by a real request, encrypted at rest, agent read, write held for approval (nothing sent), approval single-use and
not grantable by another user, unreachable / HTTP 500 / HTTP 403 plan failures explained, bearer, OAuth2 with PKCE (state single-use),
webhooks (unsigned event is not proof, signed is), user isolation (list, check, request, delete, events, audit), disconnect erases credentials,
browser connection: not connected by name, not connected before sign-in, connected only after the owner signs in himself (page shows "Log out").
`tests/test_image.py`: a synthetic PEPSI can image sent right after a Khamsat conversation is answered from the image (no browser tool, no Khamsat). Synthetic image, not a photo.
Agent tool `use_connection`: in chat the agent listed connections and read /me from a connected service (reply quoted the service's data).
NOT DONE / NOT TESTED: continuous duplex voice (needs client-side mic, VAD, streaming STT/TTS and keys; no server code written), PDF and multi-file upload,
OAuth with a real third-party service (needs your developer app), interruption test, Khamsat live read on production (see production section).

### Round 6 production results (commit fcfc2773)
- `tests/test_connections_prod.py` against a real third-party service (httpbin.org) and production itself: ALL PASSED (bearer, basic good/bad, HTTP 500, 403, unknown host, read, write held for approval, signed webhook, isolation, health, disconnect, audit).
- `test_image.py` on production: answer about the PEPSI image, no browser tool. `test_skills.py`: 16/16.
- Khamsat (acceptance 1): FAILED. khamsat.com answers the production server with "403 Forbidden" (bot protection on datacenter addresses). The agent tried the root and www hosts, reported the block honestly and stopped. MADAR does not bypass site protection. Options: the owner signs in/browses through the live browser takeover from a session the site accepts, or an official API if Khamsat offers one.
- Not tested on production: OAuth with a real third-party app (no developer app), browser sign-in on production (verified locally only), voice.
