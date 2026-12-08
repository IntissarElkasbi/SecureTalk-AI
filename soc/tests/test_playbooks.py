import json

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.main import create_app
from app.models import Notification, PlaybookRun
from conftest import ANALYST, make_event, make_settings, rule_alerts, send
from test_rules import IP, emit, fails


def runs(client):
    return client.get("/soc/playbook-runs", auth=ANALYST).json()


def test_r001_verrouille_le_compte_et_notifie(client, clock, backend):
    fails(client, clock, 5, user="alice", target="u_alice")
    assert backend.calls == [("lock", "u_alice")]
    r = runs(client)[0]
    assert r["playbook_id"] == "PB_LOCK_ACCOUNT" and r["status"] == "success" and r["attempts"] == 1
    assert [a["type"] for a in r["actions"]] == ["lock_account", "notify_analyst"]
    notifs = client.get("/soc/notifications", auth=ANALYST).json()
    assert any("verrouille" in n["message"] for n in notifs)


def test_idempotence_pas_de_second_verrouillage(client, clock, backend):
    fails(client, clock, 8, user="alice", target="u_alice")        # 6e, 7e, 8e echecs : meme alerte
    assert backend.calls == [("lock", "u_alice")]
    aid = rule_alerts(client, "R001")[0]["alert_id"]
    assert client.app.state.playbooks.run("PB_LOCK_ACCOUNT", aid) is None      # relancer ne casse rien
    assert backend.calls == [("lock", "u_alice")] and len(runs(client)) == 1


def test_compte_inexistant_rien_verrouille_et_analyste_notifie(client, clock, backend):
    fails(client, clock, 5, user="inconnu", target=None)
    assert backend.calls == []
    r = runs(client)[0]
    assert r["status"] == "skipped" and r["actions"][0]["status"] == "skipped"
    assert any("aucun compte" in n["message"] for n in client.get("/soc/notifications", auth=ANALYST).json())


def test_garde_fou_compte_admin_jamais_verrouille_automatiquement(client, clock, backend):
    fails(client, clock, 5, user="admin", target="u_admin")
    assert backend.calls == []
    r = runs(client)[0]
    assert r["status"] == "skipped" and "protege" in r["actions"][0]["detail"]


def test_garde_fou_limite_de_verrouillages_par_heure(tmp_path, clock, backend):
    app = create_app(make_settings(tmp_path, clock, max_auto_locks_per_hour=2), backend_client=backend)
    with TestClient(app) as c:
        for u in ("a1", "b2", "c3"):
            fails(c, clock, 5, user=u, target=f"u_{u}")
            clock.advance(1)
        assert [x for x in backend.calls if x[0] == "lock"] == [("lock", "u_a1"), ("lock", "u_b2")]
        statuts = sorted(r["status"] for r in c.get("/soc/playbook-runs", auth=ANALYST).json())
        assert statuts == ["pending_approval", "success", "success"]      # le 3e attend la validation de l'analyste
        pend = [r for r in c.get("/soc/playbook-runs", auth=ANALYST).json() if r["status"] == "pending_approval"][0]
        assert c.post(f"/soc/playbook-runs/{pend['run_id']}/approve", auth=ANALYST).json()["status"] == "success"
        assert ("lock", "u_c3") in backend.calls


def test_backend_en_panne_reessais_puis_echec_et_alerte(client, clock, backend):
    backend.fail = 99
    fails(client, clock, 5, user="alice", target="u_alice")
    assert backend.calls == [("lock", "u_alice")] * 3                  # 1 essai + 2 nouvelles tentatives
    r = runs(client)[0]
    assert r["status"] == "failed" and r["attempts"] == 3 and "injoignable" in r["error"]
    assert any("ECHEC" in n["message"] for n in client.get("/soc/notifications", auth=ANALYST).json())


def test_backend_revient_apres_un_echec(client, clock, backend):
    backend.fail = 1
    fails(client, clock, 5, user="alice", target="u_alice")
    r = runs(client)[0]
    assert r["status"] == "success" and r["attempts"] == 2 and len(backend.calls) == 2


def test_refus_du_backend_pas_de_reessai(client, clock, backend):
    backend.refuse = True
    fails(client, clock, 5, user="alice", target="u_alice")
    assert len(backend.calls) == 1 and runs(client)[0]["status"] == "failed"


def test_r003_mode_approval_rien_avant_la_validation(client, clock, backend):
    fails(client, clock, 5, user="alice", target="u_alice")
    backend.calls.clear()
    emit(client, clock, "LOGIN_SUCCESS", username="alice", user_id="u_alice", ip=IP, target_user="u_alice")
    pend = [r for r in runs(client) if r["playbook_id"] == "PB_LOCK_AND_ROTATE"]
    assert len(pend) == 1 and pend[0]["status"] == "pending_approval" and backend.calls == []
    r = client.post(f"/soc/playbook-runs/{pend[0]['run_id']}/approve", auth=ANALYST).json()
    assert r["status"] == "success"
    assert backend.calls == [("lock", "u_alice"), ("rotate_all", "u_alice")]
    assert client.post(f"/soc/playbook-runs/{pend[0]['run_id']}/approve", auth=ANALYST).status_code == 409


def test_min_severity_rotation_seulement_si_high(client, clock, backend):
    emit(client, clock, "GCM_AUTH_FAIL", user_id="u_bob", conv="conv_u_a_u_b")          # medium
    assert ("rotate", "conv_u_a_u_b") not in backend.calls
    emit(client, clock, "GCM_AUTH_FAIL", n=2, user_id="u_bob", conv="conv_u_a_u_b")     # escalade -> high
    assert backend.calls == [("rotate", "conv_u_a_u_b")]


def test_r005_rejeu_force_la_rotation(client, clock, backend):
    emit(client, clock, "REPLAY_DETECTED", user_id="u_bob", conv="conv_u_a_u_b")
    assert backend.calls == [("rotate", "conv_u_a_u_b")]


def test_r013_verrouille_le_coupable_pas_la_victime(client, clock, backend):
    emit(client, clock, "PACKET_REJECTED_UNAUTH", user_id="u_attaquant", ip=IP,
         details={"reason": "sender_mismatch", "claimed_sender_id": "u_victime"})
    assert backend.calls == [("lock", "u_attaquant")]


def test_dry_run_aucune_commande_envoyee(tmp_path, clock, backend):
    app = create_app(make_settings(tmp_path, clock, dry_run=True), backend_client=backend)
    with TestClient(app) as c:
        fails(c, clock, 5, user="alice", target="u_alice")
        assert backend.calls == []
        r = c.get("/soc/playbook-runs", auth=ANALYST).json()[0]
        assert r["dry_run"] is True and r["actions"][0]["status"] == "simulated"


def test_deverrouillage_reversible(client, backend):
    r = client.post("/soc/accounts/u_alice/unlock", auth=ANALYST)
    assert r.status_code == 200 and backend.calls == [("unlock", "u_alice")]
    audit = client.get("/soc/audit", auth=ANALYST).json()
    assert audit["chain_ok"] and any(e["action"] == "unlock_account" for e in audit["entries"])


def test_notify_analyst_pour_r002(client, clock, backend):
    for i in range(5):
        fails(client, clock, 1, user=f"user{i}", target=None)
    assert backend.calls == []                                           # PB_NOTIFY_ANALYST : notification seulement
    assert any("examiner" in n["message"] for n in client.get("/soc/notifications", auth=ANALYST).json())
