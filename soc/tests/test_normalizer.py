from datetime import datetime, timedelta

from app.normalizer import to_common_schema
from app.schemas import EventIn
from conftest import Clock, make_event

NOW = datetime(2026, 11, 16, 10, 0, 0)


def norm(**kw):
    clock = Clock()
    return to_common_schema(EventIn.model_validate(make_event(clock, "LOGIN_FAIL", **kw)), NOW)


def test_username_minuscules_et_ip_valide():
    e = norm(username="  ALICE ", ip="203.0.113.9")
    assert e["actor_username"] == "alice" and e["actor_ip"] == "203.0.113.9" and e["severity"] == "low"


def test_ip_invalide_devient_none():
    e = norm(username="alice", ip="999.1.1.1")
    assert e["actor_ip"] is None and e["details"]["ip_invalid"] is True


def test_ipv6_normalisee():
    assert norm(username="a1b", ip="2001:DB8:0:0:0:0:0:1")["actor_ip"] == "2001:db8::1"


def test_dates_converties_en_utc():
    ev = make_event(Clock(), "LOGIN_FAIL", username="alice")
    ev["timestamp"] = "2026-11-16T11:00:00+01:00"
    e = to_common_schema(EventIn.model_validate(ev), NOW)
    assert e["timestamp"] == NOW and not e["clock_skew"]


def test_horloge_future_ou_trop_ancienne_marquee_pas_perdue():
    for decalage in (timedelta(minutes=6), -timedelta(hours=25)):
        ev = make_event(Clock(), "LOGIN_FAIL", username="alice")
        ev["timestamp"] = (NOW + decalage).strftime("%Y-%m-%dT%H:%M:%SZ")
        e = to_common_schema(EventIn.model_validate(ev), NOW)
        assert e["clock_skew"] is True and e["effective_at"] == NOW           # on utilise l'heure de reception


def test_horloge_dans_la_tolerance():
    ev = make_event(Clock(), "LOGIN_FAIL", username="alice")
    ev["timestamp"] = (NOW + timedelta(minutes=4)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert to_common_schema(EventIn.model_validate(ev), NOW)["clock_skew"] is False


def test_details_trop_gros_tronques():
    ev = make_event(Clock(), "LOGIN_FAIL", username="alice", details={f"k{i}": "v" * 150 for i in range(20)})
    assert to_common_schema(EventIn.model_validate(ev), NOW)["details"] == {"truncated": True}


def test_severite_fournie_conservee():
    assert norm(username="alice", severity="critical")["severity"] == "critical"
