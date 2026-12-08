import json
import uuid

from sqlalchemy import select

from app.models import ApiKey, AuditLog, Event
from conftest import ANALYST, KEYS, make_event, send


def test_cle_absente_401(client, clock):
    r = client.post("/soc/events", json=make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4"))
    assert r.status_code == 401 and r.json()["error"] == "INVALID_API_KEY"


def test_mauvaise_cle_401_et_journal(client, clock, app):
    r = send(client, make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4"), key="n-importe-quoi")
    assert r.status_code == 401
    with app.state.SessionLocal() as db:
        assert db.scalar(select(AuditLog).where(AuditLog.action == "invalid_api_key")) is not None


def test_cle_d_une_autre_source_403(client, clock):
    ev = make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4")              # source auth
    r = send(client, ev, key=KEYS["relay"])
    assert r.status_code == 403 and r.json()["error"] == "SOURCE_KEY_MISMATCH"


def test_cles_stockees_hachees(app):
    with app.state.SessionLocal() as db:
        for row in db.scalars(select(ApiKey)):
            assert row.key_hash not in KEYS.values() and len(row.key_hash) == 64


def test_evenement_valide_202_et_stocke(client, clock, app):
    ev = make_event(clock, "LOGIN_FAIL", username="Alice", ip="203.0.113.9")
    r = send(client, ev)
    assert r.status_code == 202 and r.json()["event_id"] == ev["event_id"]
    with app.state.SessionLocal() as db:
        e = db.get(Event, ev["event_id"])
        assert e.actor_username == "alice" and e.severity == "low"        # minuscules + gravite par defaut


def test_corps_trop_grand_413(client, clock):
    ev = make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4", details={"a": "x" * 190})
    corps = json.dumps(ev) + " " * 20000
    r = client.post("/soc/events", content=corps, headers={"X-API-Key": KEYS["auth"], "Content-Type": "application/json"})
    assert r.status_code == 413


def test_formats_invalides_400(client, clock):
    base = make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4")
    for modif in (dict(event_id="pas-un-uuid"), dict(timestamp="hier"), dict(event_type="INCONNU"),
                  dict(severity="enorme"), dict(actor={"user_id": None, "username": None, "ip": None}),
                  dict(event_type="GCM_AUTH_FAIL")):          # type incompatible avec la source 'auth'
        r = send(client, {**base, **modif})
        assert r.status_code == 400 and r.json()["error"] == "INVALID_FORMAT", modif
    assert client.post("/soc/events", content="pas du json", headers={"X-API-Key": KEYS["auth"]}).status_code == 400
    assert client.post("/soc/events", content="[1,2]", headers={"X-API-Key": KEYS["auth"]}).status_code == 400


def test_heartbeat_sans_acteur_accepte(client, clock):
    assert send(client, make_event(clock, "HEARTBEAT", source="relay")).status_code == 202


# ----------------------------------------------------------------- PrivacyGuard
def test_privacy_details_text_400(client, clock):
    r = send(client, make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4", details={"text": "Bonjour secret"}))
    assert r.status_code == 400 and r.json()["error"] == "PRIVACY_VIOLATION"
    assert "Bonjour" not in r.text                            # la valeur n'est jamais renvoyee


def test_privacy_tous_les_champs_interdits_meme_imbriques(client, clock):
    for champ in ("message", "text", "plaintext", "content", "body", "key", "session_key", "private_key",
                  "password", "token", "ciphertext", "TEXT"):
        ev = make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4", details={"a": {"b": [{champ: "x"}]}})
        assert send(client, ev).status_code == 400, champ


def test_privacy_texte_long_et_secret_base64(client, clock):
    for valeur in ("x" * 201, "QUJD" * 20):                   # >200 caracteres ; Base64 > 64 caracteres
        ev = make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4", details={"note": valeur})
        assert send(client, ev).status_code == 400


def test_privacy_champ_interdit_a_la_racine(client, clock):
    ev = make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4", message="texte en clair")
    assert send(client, ev).status_code == 400


def test_privacy_evenement_interne_sans_valeur(client, clock, app):
    send(client, make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4", details={"text": "SECRET-123"}))
    with app.state.SessionLocal() as db:
        e = db.scalar(select(Event).where(Event.event_type == "PRIVACY_VIOLATION_BLOCKED"))
        assert e is not None and "SECRET-123" not in e.details_json and "details.text" in e.details_json


def test_doublon_202_sans_reinserer(client, clock, app):
    ev = make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4")
    assert send(client, ev).status_code == 202 and send(client, ev).status_code == 202
    with app.state.SessionLocal() as db:
        assert len(db.scalars(select(Event).where(Event.event_id == ev["event_id"])).all()) == 1


def test_debit_par_source_429(tmp_path, clock, backend):
    from fastapi.testclient import TestClient
    from app.main import create_app
    from conftest import make_settings
    app = create_app(make_settings(tmp_path, clock, events_per_second=5), backend_client=backend)
    with TestClient(app) as c:
        codes = [send(c, make_event(clock, "MESSAGE_DELIVERED", user_id="u_1")).status_code for _ in range(8)]
        assert codes.count(202) == 5 and codes.count(429) == 3


def test_version_du_contrat(client, clock):
    ev = make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4")
    h = {"X-API-Key": KEYS["auth"]}
    assert client.post("/soc/events", json=ev, headers={**h, "X-Contract-Version": "1.0"}).status_code == 202
    ev2 = make_event(clock, "LOGIN_FAIL", username="alice", ip="1.2.3.4")
    r = client.post("/soc/events", json=ev2, headers={**h, "X-Contract-Version": "0.9"})
    assert r.status_code == 400 and r.json()["error"] == "CONTRACT_VERSION_MISMATCH"


def test_health_sans_authentification(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["service"] == "soc" and r.json()["rules"] == 13


def test_api_analyste_protegee(client):
    for url in ("/soc/alerts", "/soc/events", "/soc/metrics", "/soc/incidents", "/soc/rules", "/soc/audit"):
        assert client.get(url).status_code == 401, url
    assert client.get("/soc/alerts", auth=("analyst", "mauvais")).status_code == 401
    assert client.get("/soc/alerts", auth=ANALYST).status_code == 200
