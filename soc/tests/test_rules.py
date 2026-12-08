"""Chaque regle : un test qui l'active (cas positif) et un test qui ne l'active pas (sous le seuil / hors fenetre)."""
import json

import pytest

from conftest import ANALYST, make_event, rule_alerts, send, alerts

IP = "203.0.113.9"


def fails(client, clock, n, user="alice", ip=IP, gap=1, target="u_alice"):
    for _ in range(n):
        assert send(client, make_event(clock, "LOGIN_FAIL", username=user, ip=ip, target_user=target,
                                       details={"reason": "bad_password"})).status_code == 202
        clock.advance(gap)


def emit(client, clock, etype, n=1, gap=1, **kw):
    for _ in range(n):
        assert send(client, make_event(clock, etype, **kw)).status_code == 202
        clock.advance(gap)


# ------------------------------------------------------------------ R001
def test_r001_active(client, clock):
    fails(client, clock, 5)
    a = rule_alerts(client, "R001")
    assert len(a) == 1 and a[0]["severity"] == "high" and a[0]["entity_value"] == "alice"
    assert a[0]["entity_user_id"] == "u_alice" and a[0]["attack_id"] == "T1110" and a[0]["event_count"] == 5


def test_r001_sous_le_seuil(client, clock):
    fails(client, clock, 4)
    assert rule_alerts(client, "R001") == []


def test_r001_hors_fenetre(client, clock):
    fails(client, clock, 5, gap=40)          # 5 echecs en 160 s : jamais 5 dans une fenetre de 120 s
    assert rule_alerts(client, "R001") == []


def test_r001_comptes_differents_ne_s_additionnent_pas(client, clock):
    for u in ("a1", "b2", "c3", "d4", "e5"):
        fails(client, clock, 1, user=u)
    assert rule_alerts(client, "R001") == []


# ------------------------------------------------------------------ deduplication
def test_deduplication_8_echecs_une_alerte_compteur_8(client, clock):
    fails(client, clock, 8)
    a = rule_alerts(client, "R001")
    assert len(a) == 1 and a[0]["event_count"] == 8


def test_nouvelle_alerte_apres_le_cooldown(client, clock):
    fails(client, clock, 5)
    clock.advance(400)                               # cooldown de 300 s depasse
    fails(client, clock, 5)
    assert len(rule_alerts(client, "R001")) == 2


def test_alerte_fermee_pas_de_deduplication(client, clock):
    fails(client, clock, 5)
    aid = rule_alerts(client, "R001")[0]["alert_id"]
    assert client.patch(f"/soc/alerts/{aid}", json={"status": "false_positive", "reason": "test"}, auth=ANALYST).status_code == 200
    fails(client, clock, 5)
    assert len(rule_alerts(client, "R001")) == 2


# ------------------------------------------------------------------ R002
def test_r002_active(client, clock):
    for i in range(5):
        fails(client, clock, 1, user=f"user{i}", target=None)
    a = rule_alerts(client, "R002")
    assert len(a) == 1 and a[0]["entity_type"] == "ip" and a[0]["entity_value"] == IP and a[0]["attack_id"] == "T1110.003"


def test_r002_sous_le_seuil_et_meme_utilisateur(client, clock):
    for i in range(4):
        fails(client, clock, 1, user=f"user{i}", target=None)
    assert rule_alerts(client, "R002") == []
    fails(client, clock, 8, user="alice", ip="198.51.100.77")   # beaucoup d'echecs mais UN seul nom : pas du spraying
    assert rule_alerts(client, "R002") == []


# ------------------------------------------------------------------ R003
def test_r003_active_critique_incident_automatique(client, clock):
    fails(client, clock, 5)
    emit(client, clock, "LOGIN_SUCCESS", username="alice", user_id="u_alice", ip=IP, target_user="u_alice")
    a = rule_alerts(client, "R003")
    assert len(a) == 1 and a[0]["severity"] == "critical" and a[0]["entity_user_id"] == "u_alice"
    assert a[0]["status"] == "incident" and a[0]["incident_id"]          # Critical : incident ouvert automatiquement


def test_r003_pas_assez_d_echecs(client, clock):
    fails(client, clock, 4)
    emit(client, clock, "LOGIN_SUCCESS", username="alice", user_id="u_alice", ip=IP)
    assert rule_alerts(client, "R003") == []


def test_r003_echecs_hors_fenetre(client, clock):
    fails(client, clock, 5)
    clock.advance(700)
    emit(client, clock, "LOGIN_SUCCESS", username="alice", user_id="u_alice", ip=IP)
    assert rule_alerts(client, "R003") == []


def test_r003_succes_d_un_autre_compte(client, clock):
    fails(client, clock, 5)
    emit(client, clock, "LOGIN_SUCCESS", username="bob", user_id="u_bob", ip=IP)
    assert rule_alerts(client, "R003") == []


# ------------------------------------------------------------------ R004 (deux niveaux)
def test_r004_un_tag_invalide_medium(client, clock):
    emit(client, clock, "GCM_AUTH_FAIL", user_id="u_bob", conv="conv_u_alice_u_bob")
    a = rule_alerts(client, "R004")
    assert len(a) == 1 and a[0]["severity"] == "medium" and a[0]["conversation_id"] == "conv_u_alice_u_bob"


def test_r004_trois_tags_high_meme_alerte(client, clock):
    emit(client, clock, "GCM_AUTH_FAIL", user_id="u_bob", conv="conv_u_alice_u_bob")
    emit(client, clock, "CMAC_AUTH_FAIL", user_id="u_bob", conv="conv_u_alice_u_bob")
    assert rule_alerts(client, "R004")[0]["severity"] == "medium"        # 2 : toujours medium
    emit(client, clock, "GCM_AUTH_FAIL", user_id="u_bob", conv="conv_u_alice_u_bob")
    a = rule_alerts(client, "R004")
    assert len(a) == 1 and a[0]["severity"] == "high" and a[0]["event_count"] == 3


def test_r004_conversations_differentes_alertes_differentes(client, clock):
    emit(client, clock, "GCM_AUTH_FAIL", user_id="u_bob", conv="conv_u_a_u_b")
    emit(client, clock, "GCM_AUTH_FAIL", user_id="u_bob", conv="conv_u_c_u_d")
    assert len(rule_alerts(client, "R004")) == 2


# ------------------------------------------------------------------ R005
def test_r005_active_et_negatif(client, clock):
    emit(client, clock, "KEY_ROTATED", user_id="u_bob", conv="conv_u_a_u_b")
    assert rule_alerts(client, "R005") == []
    emit(client, clock, "REPLAY_DETECTED", user_id="u_bob", conv="conv_u_a_u_b")
    a = rule_alerts(client, "R005")
    assert len(a) == 1 and a[0]["severity"] == "high" and a[0]["attack_id"] == "T1557"


# ------------------------------------------------------------------ R006 / R007
def test_r006_phishing_detecte(client, clock):
    emit(client, clock, "MESSAGE_SCANNED_SAFE", user_id="u_x")
    assert rule_alerts(client, "R006") == []
    emit(client, clock, "PHISHING_DETECTED", user_id="u_x", target_user="u_v1")
    a = rule_alerts(client, "R006")
    assert len(a) == 1 and a[0]["severity"] == "medium"


def test_r007_campagne_active(client, clock):
    for v in ("u_v1", "u_v2", "u_v3"):
        emit(client, clock, "PHISHING_DETECTED", user_id="u_x", target_user=v)
    a = rule_alerts(client, "R007")
    assert len(a) == 1 and a[0]["severity"] == "high" and a[0]["entity_user_id"] == "u_x"


def test_r007_negatifs(client, clock):
    for v in ("u_v1", "u_v2"):                                            # 2 victimes
        emit(client, clock, "PHISHING_DETECTED", user_id="u_x", target_user=v)
    assert rule_alerts(client, "R007") == []
    for _ in range(4):                                                    # meme victime, plusieurs fois
        emit(client, clock, "PHISHING_DETECTED", user_id="u_y", target_user="u_v1")
    assert rule_alerts(client, "R007") == []


# ------------------------------------------------------------------ R008
def test_r008_active_et_sous_le_seuil(client, clock):
    emit(client, clock, "PACKET_REJECTED_UNAUTH", n=4, ip="198.51.100.7", details={"reason": "invalid_token"})
    assert rule_alerts(client, "R008") == []
    emit(client, clock, "PACKET_REJECTED_UNAUTH", ip="198.51.100.7", details={"reason": "missing_token"})
    assert len(rule_alerts(client, "R008")) == 1


def test_r008_hors_fenetre(client, clock):
    emit(client, clock, "PACKET_REJECTED_UNAUTH", n=5, gap=20, ip="198.51.100.7", details={"reason": "invalid_token"})
    assert rule_alerts(client, "R008") == []


# ------------------------------------------------------------------ R009 / R010 / R011
def test_r009(client, clock):
    emit(client, clock, "RATE_LIMIT_EXCEEDED", n=2, user_id="u_1a", ip=IP)
    assert rule_alerts(client, "R009") == []
    emit(client, clock, "RATE_LIMIT_EXCEEDED", user_id="u_1a", ip=IP)
    assert len(rule_alerts(client, "R009")) == 1


def test_r010(client, clock):
    emit(client, clock, "KEY_EXCHANGE_FAIL", n=2, user_id="u_b", conv="conv_u_a_u_b")
    assert rule_alerts(client, "R010") == []
    emit(client, clock, "KEY_EXCHANGE_FAIL", user_id="u_b", conv="conv_u_a_u_b")
    a = rule_alerts(client, "R010")
    assert len(a) == 1 and a[0]["severity"] == "high"


def test_r011(client, clock):
    emit(client, clock, "USER_OVERRODE_WARNING", n=2, user_id="u_1a")
    assert rule_alerts(client, "R011") == []
    emit(client, clock, "USER_OVERRODE_WARNING", user_id="u_1a")
    a = rule_alerts(client, "R011")
    assert len(a) == 1 and a[0]["severity"] == "low"


# ------------------------------------------------------------------ R012 (absence)
def heartbeat(client, clock, source, ago):
    ev = make_event(clock, "HEARTBEAT", source=source, offset=-ago)
    assert send(client, ev).status_code == 202


def test_r012_source_silencieuse(client, clock):
    heartbeat(client, clock, "relay", 280)           # recu... puis plus rien
    clock.advance(60)                                # dernier signal il y a 340 s > 300 s
    r = client.post("/soc/admin/check-absence", auth=ANALYST)
    assert r.status_code == 200
    a = rule_alerts(client, "R012")
    assert len(a) == 1 and a[0]["entity_value"] == "relay" and a[0]["entity_type"] == "source"


def test_r012_sources_actives_ou_jamais_vues(client, clock):
    heartbeat(client, clock, "relay", 60)            # actif
    client.post("/soc/admin/check-absence", auth=ANALYST)
    assert rule_alerts(client, "R012") == []         # 'auth' et 'phishing' jamais vues : pas d'alerte


def test_r012_pas_de_doublon(client, clock):
    heartbeat(client, clock, "relay", 400)
    for _ in range(3):
        client.post("/soc/admin/check-absence", auth=ANALYST)
    assert len(rule_alerts(client, "R012")) == 1


# ------------------------------------------------------------------ R013
def test_r013_usurpation_acteur_est_le_titulaire_du_jeton(client, clock):
    emit(client, clock, "PACKET_REJECTED_UNAUTH", user_id="u_attaquant", ip=IP,
         details={"reason": "sender_mismatch", "claimed_sender_id": "u_victime"})
    a = rule_alerts(client, "R013")
    assert len(a) == 1 and a[0]["entity_user_id"] == "u_attaquant" and a[0]["attack_id"] == "T1078"


def test_r013_autre_raison_ne_declenche_pas(client, clock):
    emit(client, clock, "PACKET_REJECTED_UNAUTH", user_id="u_x", ip=IP, details={"reason": "invalid_token"})
    assert rule_alerts(client, "R013") == []


# ------------------------------------------------------------------ catalogue
def test_catalogue_13_regles_avec_mitre_et_playbooks(client):
    regles = client.get("/soc/rules", auth=ANALYST).json()
    assert [r["id"] for r in regles] == [f"R{i:03d}" for i in range(1, 14)]
    assert all(r["attack_id"] for r in regles)


def test_rechargement_des_regles(client):
    assert client.post("/soc/rules/reload", auth=ANALYST).json() == {"rules": 13}


# ------------------------------------------------------------------ R005 : doublon refuse par le backend (409)
def test_r005_doublon_refuse_par_le_backend(client, clock, backend):
    emit(client, clock, "PACKET_REJECTED_DUPLICATE", user_id="u_alice", ip=IP, target_user="u_bob",
         conv="conv_u_alice_u_bob", details={"message_id": "6c0e4b7a-1d2f-4e55-8f10-0a9b9c1d2e3f", "mode": "CMAC", "counter": 4})
    a = rule_alerts(client, "R005")
    assert len(a) == 1 and a[0]["severity"] == "high" and a[0]["conversation_id"] == "conv_u_alice_u_bob"
    assert backend.calls == [("rotate", "conv_u_alice_u_bob")]
