import sys
import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import utcnow
from app.main import create_app
from app.schemas import EventIn
from conftest import ANALYST, KEYS, make_event, make_settings

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "simulator"))
import attacks  # noqa: E402


def test_1000_evenements_en_quelques_secondes(app, clock):
    """Performance simple (guide 6.18) : des index sur les colonnes de recherche des regles."""
    collector = app.state.collector
    t0 = time.perf_counter()
    with app.state.SessionLocal() as db:
        for i in range(1000):
            ev = EventIn.model_validate(make_event(clock, "MESSAGE_DELIVERED", user_id=f"u_{i % 50}", ip="192.0.2.1"))
            collector.ingest(db, ev)
    duree = time.perf_counter() - t0
    print(f"\n1000 evenements ingeres et evalues en {duree:.2f} s")
    assert duree < 15


@pytest.fixture
def rt_client(tmp_path, backend):
    """SOC avec la VRAIE horloge (le simulateur envoie des horodatages reels)."""
    app = create_app(make_settings(tmp_path, utcnow), backend_client=backend)
    with TestClient(app) as c:
        yield c


def sender(c):
    return attacks.SocSender("", keys=KEYS, client=c, sleep=lambda s: None)


def alertes(c, **p):
    return c.get("/soc/alerts", params=p, auth=ANALYST).json()


def test_simulateur_brute_force(rt_client, backend):
    msg = attacks.brute_force(sender(rt_client), "alice", "u_alice")
    assert "R001" in msg and [a["rule_id"] for a in alertes(rt_client)] == ["R001"]
    assert backend.calls == [("lock", "u_alice")]


def test_simulateur_scenarios_et_regles_attendues(rt_client):
    s = sender(rt_client)
    attacks.spraying(s)
    attacks.brute_then_success(s, "bob", "u_bob", "198.51.100.5")
    attacks.replay(s)
    attacks.tag_tamper(s, "conv_u_c_u_d", "u_d")
    attacks.phishing_campaign(s, "u_9z", 4)
    attacks.flood(s, "u_1a")
    attacks.unauth_burst(s)
    attacks.spoof(s, "u_att", "u_vic")
    attacks.key_exchange_fail(s, "conv_u_e_u_f", "u_f")
    attacks.ignored_warnings(s, "u_w")
    attacks.duplicate(s, "u_dup", "conv_u_dup_u_zzz")
    attacks.silence(s, "relay")
    rt_client.post("/soc/admin/check-absence", auth=ANALYST)
    attendues = {"R001", "R002", "R003", "R004", "R005", "R006", "R007", "R008", "R009", "R010", "R011", "R012", "R013"}
    assert attendues <= {a["rule_id"] for a in alertes(rt_client)}
    assert set(s.statuses) == {202}


def test_simulateur_privacy_violation_refuse(rt_client):
    assert "REFUSE" in attacks.privacy_violation(sender(rt_client))


def test_trafic_normal_aucune_alerte(rt_client):
    """Prouve que le SOC ne declenche pas d'alerte quand tout est normal (faux positifs)."""
    s = sender(rt_client)
    attacks.normal_traffic(s, minutes=5, fast=True)
    assert set(s.statuses) == {202} and s.sent > 80
    rt_client.post("/soc/admin/check-absence", auth=ANALYST)
    assert alertes(rt_client) == []
    m = rt_client.get("/soc/metrics", auth=ANALYST).json()
    assert m["alerts_total"] == 0 and all(x["state"] in ("ok", "never") for x in m["sources"])


def test_simulateur_cle_invalide_signale(rt_client):
    s = attacks.SocSender("", keys={k: "mauvaise" for k in KEYS}, client=rt_client, sleep=lambda x: None)
    attacks.brute_force(s)
    assert set(s.statuses) == {401}
