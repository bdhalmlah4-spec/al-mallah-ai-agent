import os, time, json, httpx

BASE = os.environ.get("MADAR_BASE", "http://127.0.0.1:8000")


class Client:
    def __init__(self, base=BASE):
        self.http = httpx.Client(base_url=base, timeout=180)
        email = f"e2e{int(time.time()*1000)}@example.com"
        r = self.http.post("/api/auth/register", json={"email": email, "password": "TestPass12345", "name": "E2E"})
        r.raise_for_status()
        self.token = r.json()["token"]
        self.http.headers["authorization"] = f"Bearer {self.token}"
        self.email = email

    def chat(self, message, conversation_id=None, **kw):
        r = self.http.post("/api/chat", json={"message": message, "conversation_id": conversation_id, **kw})
        r.raise_for_status()
        return r.json()

    def messages(self, conv):
        return self.http.get(f"/api/conversations/{conv}/messages").json()

    def wait_message(self, conv, pred, timeout=420):
        end = time.time() + timeout
        while time.time() < end:
            data = self.messages(conv)
            msgs = data["messages"] if isinstance(data, dict) else data
            for m in msgs:
                if m["role"] == "assistant" and pred(m):
                    return m
            time.sleep(5)
        raise TimeoutError("no matching message")
