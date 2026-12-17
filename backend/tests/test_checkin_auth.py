"""Testes da autenticação do checkin do collector (issue #13).

POST /api/hosts/checkin exige `Authorization: Bearer <COLLECTOR_API_TOKEN>`.
Roda na app ASGI real (sem httpx) com SQLite em memória, no mesmo padrão de
test_collect_failures.py.

Run in the PR backend container: python -m unittest discover -s tests -v
"""

import asyncio
import json
import unittest
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.main as main
from app.core.config import settings
from app.core.database import Base, Host, get_db

CHECKIN_PATH = "/api/hosts/checkin"
VALID_TOKEN = "token-de-teste-do-collector"
PAYLOAD = {
    "hostname": "AUTH-PROBE",
    "hardware": {"manufacturer": "Dell Inc.", "model": "OptiPlex", "serial": "AUTH123"},
}


def asgi_post(path, payload, headers=None):
    """POST mínimo na app ASGI; retorna (status, body_bytes)."""
    body = json.dumps(payload).encode("utf-8")
    raw_headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode()),
    ]
    for name, value in (headers or {}).items():
        raw_headers.append((name.lower().encode(), value.encode("utf-8")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": b"",
        "root_path": "",
        "headers": raw_headers,
        "client": ("127.0.0.1", 0),
        "server": ("test", 80),
    }
    sent = {"done": False}
    messages = []

    async def receive():
        if not sent["done"]:
            sent["done"] = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message):
        messages.append(message)

    asyncio.run(main.app(scope, receive, send))
    start = next(m for m in messages if m["type"] == "http.response.start")
    chunks = b"".join(
        m.get("body", b"") for m in messages if m["type"] == "http.response.body"
    )
    return start["status"], chunks


class CheckinAuthTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine(
            "sqlite:///:memory:", poolclass=StaticPool,
            connect_args={"check_same_thread": False},
        )
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, expire_on_commit=False)
        db = sessions()
        self.addCleanup(db.close)
        self.db = db
        main.app.dependency_overrides[get_db] = lambda: db
        self.addCleanup(main.app.dependency_overrides.clear)
        self.configure_token(VALID_TOKEN)

    def configure_token(self, value):
        patcher = patch.object(settings, "COLLECTOR_API_TOKEN", value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def host_count(self):
        self.db.expire_all()
        return self.db.query(Host).filter(Host.hostname == PAYLOAD["hostname"]).count()

    def test_checkin_without_token_is_401_and_does_not_write(self):
        status, _ = asgi_post(CHECKIN_PATH, PAYLOAD)
        self.assertEqual(status, 401)
        self.assertEqual(self.host_count(), 0)

    def test_checkin_with_wrong_token_is_401_and_does_not_write(self):
        status, _ = asgi_post(
            CHECKIN_PATH, PAYLOAD, {"Authorization": "Bearer token-errado"},
        )
        self.assertEqual(status, 401)
        self.assertEqual(self.host_count(), 0)

    def test_checkin_with_malformed_authorization_is_401(self):
        for header in ("Basic dXNlcjpwYXNz", "Bearer", "Bearer   ", VALID_TOKEN):
            with self.subTest(header=header):
                status, _ = asgi_post(CHECKIN_PATH, PAYLOAD, {"Authorization": header})
                self.assertEqual(status, 401)
                self.assertEqual(self.host_count(), 0)

    def test_checkin_with_right_token_is_200(self):
        status, body = asgi_post(
            CHECKIN_PATH, PAYLOAD, {"Authorization": f"Bearer {VALID_TOKEN}"},
        )
        self.assertEqual(status, 200, body[:200])
        self.assertEqual(self.host_count(), 1)

    def test_default_or_empty_server_token_closes_the_route(self):
        for configured in ("", "token-do-collector", "   "):
            with self.subTest(configured=configured):
                self.db.query(Host).filter(Host.hostname == PAYLOAD["hostname"]).delete()
                self.db.commit()
                with patch.object(settings, "COLLECTOR_API_TOKEN", configured):
                    # nem o token padrão nem um token qualquer passam
                    for header in ({"Authorization": f"Bearer {configured or 'x'}"},
                                   {"Authorization": "Bearer token-do-collector"}):
                        status, _ = asgi_post(CHECKIN_PATH, PAYLOAD, header)
                        self.assertNotIn(status, (200, 201))
                        self.assertEqual(self.host_count(), 0)


if __name__ == "__main__":
    unittest.main()
