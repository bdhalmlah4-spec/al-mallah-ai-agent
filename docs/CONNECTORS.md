# Universal Connections: adding a service without code

A connector is a JSON spec. POST it to `/api/connections` together with the secure fields; no deploy is needed.

```json
{"spec": {"name": "My service", "method": "api_key", "base_url": "https://api.example.com",
          "auth": {"in": "header", "name": "X-API-Key"},
          "test": {"method": "GET", "path": "/me", "expect_status": [200], "expect_json_key": "user"},
          "permissions": ["read orders"]},
 "secrets": {"api_key": "..."}}
```

Methods and the secure fields they take: `api_key` (api_key), `bearer` (token), `basic` (username, password),
`oauth2` (client_id, client_secret; spec.oauth has authorize_url, token_url, scopes), `webhook` (none; returns a private URL
and signing secret once), `browser` (none; you sign in yourself in the live browser).

Flow: `POST /api/connections/discover {url}` suggests methods from `.well-known` metadata, OpenAPI and WWW-Authenticate
(it says what is possible, never that it works). Then create. Status is `connected` only after the real test passes:
a request returning an expected status (api_key, bearer, basic, oauth2), a verified signed event (webhook), or page evidence
of sign-in (browser). Otherwise `failed` with the reason and what the user must do (wrong key, missing scope, paid plan, developer approval).

Rules the platform enforces: secrets are encrypted per user and never returned; private/local addresses are refused;
reads run directly, writes (`POST/PUT/PATCH/DELETE`) wait for a single-use approval (`/api/connections/approvals/{id}/approve`);
every action is in `/api/connections/audit`; `POST /api/connections/health` re-tests everything;
`DELETE /api/connections/{id}` erases the credentials (also remove MADAR in the service's own settings).

Testing a new connector: create it with a wrong secret (must be `failed`), then the right one (must be `connected`), then read through
`POST /api/connections/{id}/request`. See `tests/test_connections.py`.
Terms of service: use official APIs or sign-in the service permits; MADAR does not bypass CAPTCHA, rate limits or bot protection.
