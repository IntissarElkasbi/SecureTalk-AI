"""Cycle de vie des alertes, incidents, metriques (valeurs verifiees a la main), correlation."""
import pytest

from conftest import ANALYST, make_event, rule_alerts, send
from test_rules import IP, emit, fails


def patch(client, aid, status, reason=None):
    return client.patch(f"/soc/alerts/{aid}", json={"status": status, "reason": reason}, auth=ANALYST)


def une_alerte(client, clock):
    fails(client, clock, 5, user="alice", target="u_alice")
    return rule_alerts(client, "R001")[0]["alert_id"]


# ------------------------------------------------------------------ cycle de vie des alertes
def test_new_triage_incident_resolved(client, clock):
    aid = une_alerte(client, clock)
    assert patch(client, aid, "triage").json()["status"] == "triage"
    assert patch(client, aid, "incident").json()["status"] == "incident"
    assert patch(client, aid, "resolved").json()["status"] == "resolved"


def test_faux_positif_exige_une_raison(client, clock):
    aid = une_alerte(client, clock)
    r = patch(client, aid, "false_positive")
    assert r.status_code == 400 and r.json()["error"] == "REASON_REQUIRED"
    r = patch(client, aid, "false_positive", "test de charge interne")
    assert r.status_code == 200 and r.json()["fp_reason"] == "test de charge interne"


def test_transitions_invalides(client, clock):
    aid = une_alerte(client, clock)
    patch(client, aid, "false_positive", "raison")
    assert patch(client, aid, "triage").status_code == 409
    assert patch(client, aid, "n-importe-quoi").status_code == 400
    assert client.patch("/soc/alerts/9999", json={"status": "triage"}, auth=ANALYST).status_code == 404


def test_changements_de_statut_dans_audit_log(client, clock):
    aid = une_alerte(client, clock)
    patch(client, aid, "triage")
    e = [x for x in client.get("/soc/audit", auth=ANALYST).json()["entries"] if x["action"] == "alert_status"][0]
    assert e["actor"] == "analyst" and e["details"]["from"] == "new" and e["details"]["to"] == "triage"


def test_audit_chaine_detecte_une_modification(client, clock, app):
    from app.db import verify_audit_chain
    from app.models import AuditLog
    aid = une_alerte(client, clock)
    patch(client, aid, "triage")
    patch(client, aid, "incident")
    with app.state.SessionLocal() as db:
        assert verify_audit_chain(db)
        ligne = db.get(AuditLog, 1)
        ligne.action = "falsifie"
        db.commit()
        assert not verify_audit_chain(db)


def test_filtres_et_tri_par_gravite(client, clock):
    fails(client, clock, 5, user="alice", target="u_alice")                       # high
    emit(client, clock, "PHISHING_DETECTED", user_id="u_x", target_user="u_v")    # medium
    emit(client, clock, "USER_OVERRODE_WARNING", n=3, user_id="u_y")              # low
    tous = client.get("/soc/alerts", auth=ANALYST).json()
    assert [a["severity"] for a in tous] == sorted([a["severity"] for a in tous],
                                                   key=lambda s: -{"critical": 4, "high": 3, "medium": 2, "low": 1}[s])
    assert {a["rule_id"] for a in client.get("/soc/alerts?severity=low", auth=ANALYST).json()} == {"R011"}
    assert len(client.get("/soc/alerts?status=triage", auth=ANALYST).json()) == 0


# ------------------------------------------------------------------ incidents
def test_incident_complet_notes_chronologie_cloture(client, clock):
    aid = une_alerte(client, clock)
    r = client.post("/soc/incidents", json={"title": "Brute force sur alice", "alert_ids": [aid]}, auth=ANALYST)
    assert r.status_code == 201
    iid = r.json()["incident_id"]
    assert r.json()["severity"] == "high" and r.json()["owner"] == "analyst" and r.json()["status"] == "open"
    assert client.get(f"/soc/alerts/{aid}", auth=ANALYST).json()["status"] == "incident"
    n = client.post(f"/soc/incidents/{iid}/notes", json={"text": "[10:22] Verifie : 5 LOGIN_FAIL sur alice."}, auth=ANALYST)
    assert n.status_code == 201
    assert client.post(f"/soc/incidents/{iid}/status", json={"status": "investigating"}, auth=ANALYST).status_code == 200
    assert client.post(f"/soc/incidents/{iid}/status", json={"status": "contained"}, auth=ANALYST).status_code == 200
    d = client.get(f"/soc/incidents/{iid}", auth=ANALYST).json()
    kinds = [t["kind"] for t in d["timeline"]]
    assert "alert" in kinds and "event" in kinds and "note" in kinds and "playbook" in kinds
    assert [t["time"] for t in d["timeline"]] == sorted(t["time"] for t in d["timeline"])
    c = client.post(f"/soc/incidents/{iid}/close",
                    json={"closure_code": "true_positive_contained", "conclusion": "Force brute confirmee, compte verrouille."},
                    auth=ANALYST)
    assert c.status_code == 200 and c.json()["status"] == "closed"
    assert client.get(f"/soc/alerts/{aid}", auth=ANALYST).json()["status"] == "resolved"


def test_cloture_codes_et_conclusion_obligatoires(client, clock):
    aid = une_alerte(client, clock)
    iid = client.post("/soc/incidents", json={"title": "t", "alert_ids": [aid]}, auth=ANALYST).json()["incident_id"]
    assert client.post(f"/soc/incidents/{iid}/close", json={"closure_code": "nimporte", "conclusion": "assez long"},
                       auth=ANALYST).status_code == 400
    assert client.post(f"/soc/incidents/{iid}/close", json={"closure_code": "false_positive", "conclusion": ""},
                       auth=ANALYST).status_code == 400
    ok = client.post(f"/soc/incidents/{iid}/close", json={"closure_code": "benign_true_positive",
                                                         "conclusion": "Test interne planifie."}, auth=ANALYST)
    assert ok.status_code == 200
    assert client.post(f"/soc/incidents/{iid}/close", json={"closure_code": "benign_true_positive",
                                                           "conclusion": "Test interne planifie."}, auth=ANALYST).status_code == 409


def test_alerte_deja_rattachee_refusee(client, clock):
    aid = une_alerte(client, clock)
    client.post("/soc/incidents", json={"title": "t", "alert_ids": [aid]}, auth=ANALYST)
    assert client.post("/soc/incidents", json={"title": "t2", "alert_ids": [aid]}, auth=ANALYST).status_code == 409
    assert client.post("/soc/incidents", json={"title": "t3", "alert_ids": []}, auth=ANALYST).status_code == 400


def test_statut_incident_dans_l_ordre(client, clock):
    aid = une_alerte(client, clock)
    iid = client.post("/soc/incidents", json={"title": "t", "alert_ids": [aid]}, auth=ANALYST).json()["incident_id"]
    assert client.post(f"/soc/incidents/{iid}/status", json={"status": "contained"}, auth=ANALYST).status_code == 200
    assert client.post(f"/soc/incidents/{iid}/status", json={"status": "investigating"}, auth=ANALYST).status_code == 409


# ------------------------------------------------------------------ metriques (calcul a la main)
def test_metriques_sur_donnees_connues(client, clock):
    fails(client, clock, 5, user="alice", target="u_alice")        # evts a t0..t0+4 ; alerte creee a t0+4 -> MTTD = 4 s
    a1 = rule_alerts(client, "R001")[0]["alert_id"]
    clock.advance(116)                                              # horloge = t0+121
    patch(client, a1, "triage")                                     # alice triee a t0+121 -> MTTA alice = 121 - 4 = 117 s
    fails(client, clock, 5, user="bob", target="u_bob")             # bob : evts t0+121..125, alerte a t0+125 (MTTD 4 s)
    a2 = [a for a in rule_alerts(client, "R001") if a["entity_value"] == "bob"][0]["alert_id"]
    patch(client, a2, "triage")
    patch(client, a2, "false_positive", "faute de frappe")
    m = client.get("/soc/metrics", auth=ANALYST).json()
    assert m["mttd_seconds"] == 4.0
    # bob est triee a t0+126 (l'horloge avance de 1 s apres chaque envoi) -> MTTA bob = 126 - 125 = 1 s
    assert m["mtta_seconds"] == 59.0                                # (117 + 1) / 2
    assert m["false_positive_rate"] == 0.5                          # 1 FP / 2 alertes triees
    assert m["sla_compliance"] == 1.0                               # triees bien avant 60 min (High)
    assert m["alerts_by_rule"] == {"R001": 2} and m["alerts_total"] == 2
    assert m["open_alerts_by_severity"] == {"high": 1}              # alice (triage) ouverte ; bob (faux positif) fermee
    assert m["mttr_seconds"] == 1.0                                 # seule bob est resolue : 126 - 125 = 1 s


def test_taux_de_faux_positifs_eleve_signale(client, clock):
    aid = une_alerte(client, clock)
    patch(client, aid, "false_positive", "bruit")
    assert client.get("/soc/metrics", auth=ANALYST).json()["false_positive_alerts_high"] is True


def test_sla_manque_si_non_triee_hors_delai(client, clock):
    une_alerte(client, clock)
    clock.advance(61 * 60)                                          # SLA High = 60 min depasse
    assert client.get("/soc/metrics", auth=ANALYST).json()["sla_compliance"] == 0.0


def test_sante_des_sources(client, clock):
    send(client, make_event(clock, "HEARTBEAT", source="auth"))
    clock.advance(200)
    src = {s["source"]: s for s in client.get("/soc/metrics", auth=ANALYST).json()["sources"]}
    assert src["auth"]["state"] == "warn" and src["relay"]["state"] == "never"


# ------------------------------------------------------------------ correlation
def test_alertes_liees_et_incident_automatique_critique(client, clock):
    fails(client, clock, 5, user="alice", target="u_alice")
    emit(client, clock, "LOGIN_SUCCESS", username="alice", user_id="u_alice", ip=IP, target_user="u_alice")
    r1 = rule_alerts(client, "R001")[0]
    r3 = rule_alerts(client, "R003")[0]
    assert r1["alert_id"] in client.get(f"/soc/alerts/{r3['alert_id']}", auth=ANALYST).json()["related_alert_ids"]
    assert r3["status"] == "incident"
    inc = client.get(f"/soc/incidents/{r3['incident_id']}", auth=ANALYST).json()
    assert inc["owner"] == "system" and inc["severity"] == "critical"


def test_chaine_d_attaque_compromission_probable(client, clock):
    for i in range(5):                                              # R002 : spraying (alice parmi les noms)
        fails(client, clock, 1, user="alice" if i == 0 else f"user{i}", target=None)
    fails(client, clock, 4, user="alice", target="u_alice")         # + 4 echecs sur alice (5 au total)
    emit(client, clock, "LOGIN_SUCCESS", username="alice", user_id="u_alice", ip=IP, target_user="u_alice")   # R003
    emit(client, clock, "REPLAY_DETECTED", user_id="u_alice", conv="conv_u_alice_u_bob")                     # R005
    corr = rule_alerts(client, "CORR001")
    assert len(corr) == 1 and corr[0]["severity"] == "critical" and corr[0]["rule_name"] == "Compromission probable de compte"
    emit(client, clock, "REPLAY_DETECTED", user_id="u_alice", conv="conv_u_alice_u_bob")                     # pas de doublon
    assert len(rule_alerts(client, "CORR001")) == 1


def test_pas_de_chaine_si_l_ordre_n_est_pas_respecte(client, clock):
    emit(client, clock, "REPLAY_DETECTED", user_id="u_alice", conv="conv_u_alice_u_bob")                     # R005 d'abord
    fails(client, clock, 5, user="alice", target="u_alice")
    emit(client, clock, "LOGIN_SUCCESS", username="alice", user_id="u_alice", ip=IP, target_user="u_alice")   # R003
    assert rule_alerts(client, "CORR001") == []


def test_score_de_risque_et_entite_a_surveiller(client, clock):
    emit(client, clock, "PHISHING_DETECTED", user_id="u_x", target_user="u_v", ip="203.0.113.77")             # medium = 3
    m = client.get("/soc/metrics", auth=ANALYST).json()
    ip = [r for r in m["risk"] if r["entity"] == "ip:203.0.113.77"][0]
    assert ip["score"] == 3 and ip["watch"] is False
    fails(client, clock, 5, user="alice", target="u_alice", ip="203.0.113.77")                                # high = 7
    emit(client, clock, "REPLAY_DETECTED", user_id="u_x", conv="conv_u_a_u_b", ip="203.0.113.77")             # high = 7
    m = client.get("/soc/metrics", auth=ANALYST).json()
    ip = [r for r in m["risk"] if r["entity"] == "ip:203.0.113.77"][0]
    assert ip["score"] == 3 + 7 + 7 and ip["watch"] is True        # medium + high + high = 17 > 15 : a surveiller
