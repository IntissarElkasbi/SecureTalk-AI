import itertools
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.playbooks import BackendError

KEYS = {"auth": "k-auth-test", "relay": "k-relay-test", "crypto": "k-crypto-test",
        "phishing": "k-phishing-test", "client": "k-client-test"}
INTERNAL = "cle-interne-de-test"
ANALYST = ("analyst", "mot-de-passe-analyste-123")
SOURCE_OF = {"LOGIN_FAIL": "auth", "LOGIN_SUCCESS": "auth", "LOGOUT": "auth", "HEARTBEAT": "auth",
             "PACKET_ROUTED": "relay", "MESSAGE_DELIVERED": "relay", "PACKET_REJECTED_UNAUTH": "relay",
             "RATE_LIMIT_EXCEEDED": "relay", "PACKET_REJECTED_DUPLICATE": "relay", "GCM_AUTH_FAIL": "crypto", "CMAC_AUTH_FAIL": "crypto",
             "REPLAY_DETECTED": "crypto", "KEY_EXCHANGE_FAIL": "crypto", "PHISHING_DETECTED": "phishing",
             "MESSAGE_SCANNED_SAFE": "phishing", "USER_OVERRODE_WARNING": "client", "KEY_ROTATED": "crypto",
             "REGISTER_SUCCESS": "auth", "ACCOUNT_LOCKED": "auth", "MESSAGE_BLOCKED": "client"}


class Clock:
    """Horloge de test (UTC naive) : permet de simuler le temps sans attendre."""

    def __init__(self):
        self.now = datetime(2026, 11, 16, 10, 0, 0)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


class FakeBackend:
    """Faux backend : enregistre les commandes du SOC. fail = nombre d'echecs reseau a simuler."""

    def __init__(self):
        self.calls, self.fail, self.refuse = [], 0, False

    def _do(self, name, target):
        self.calls.append((name, target))
        if self.refuse:
            raise BackendError("commande refusee : HTTP 404 USER_NOT_FOUND", False)
        if self.fail > 0:
            self.fail -= 1
            raise BackendError("backend injoignable (ConnectError)", True)
        return {"ok": True, "target": target}

    def lock_account(self, u): return self._do("lock", u)
    def unlock_account(self, u): return self._do("unlock", u)
    def force_key_rotation(self, c): return self._do("rotate", c)
    def force_key_rotation_all(self, u): return self._do("rotate_all", u)


def make_settings(tmp_path, clock, **kw):
    base = dict(database_url=f"sqlite:///{(tmp_path / 'soc.db').as_posix()}", source_keys=dict(KEYS),
                internal_key=INTERNAL, analyst_username=ANALYST[0], analyst_password=ANALYST[1],
                secret_key="secret-de-test", playbook_async=False, playbook_backoff=0.0, fast_hash=True,
                absence_check_seconds=0, clock=clock, rules_file=Settings().rules_file,
                playbooks_file=Settings().playbooks_file)
    base.update(kw)
    return Settings(**base)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def backend():
    return FakeBackend()


@pytest.fixture
def settings(tmp_path, clock):
    return make_settings(tmp_path, clock)


@pytest.fixture
def app(settings, backend):
    return create_app(settings, backend_client=backend, sleep=lambda s: None)


@pytest.fixture
def client(app):
    with TestClient(app, client=("198.51.100.1", 40000)) as c:
        yield c


_seq = itertools.count(1)


def make_event(clock, event_type, source=None, username=None, ip=None, user_id=None, target_user=None,
               conv=None, details=None, offset=0, severity=None, **extra):
    """Construit un evenement conforme au contrat 2.2 (timestamp = horloge de test + offset secondes)."""
    ev = {"event_id": str(uuid.uuid4()),
          "timestamp": (clock.now + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%SZ"),
          "source": source or SOURCE_OF[event_type], "event_type": event_type,
          "actor": {"user_id": user_id, "username": username, "ip": ip},
          "target": {"user_id": target_user, "conversation_id": conv}, "details": details or {}}
    if severity:
        ev["severity"] = severity
    ev.update(extra)
    return ev


def send(client, ev, key=None):
    return client.post("/soc/events", json=ev, headers={"X-API-Key": key or KEYS[ev["source"]]})


def alerts(client, **params):
    r = client.get("/soc/alerts", params=params, auth=ANALYST)
    assert r.status_code == 200, r.text
    return r.json()


def rule_alerts(client, rule_id):
    return alerts(client, rule=rule_id)
