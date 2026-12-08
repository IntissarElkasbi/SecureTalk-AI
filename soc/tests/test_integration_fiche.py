"""Les evenements EXACTS de la fiche d'integration Client et IA (formes reelles produites par leur code)."""
import uuid

from conftest import make_event, rule_alerts, send

ALICE, BOB = "u_86e903c5", "u_983a6311"
CONV = f"conv_{ALICE}_{BOB}"


def ev(clock, source, etype, actor, target, details, severity=None):
    e = make_event(clock, etype, source=source, details=details, severity=severity)
    e["actor"], e["target"] = actor, target
    return e


def test_exemples_de_la_fiche_acceptes(client, clock):
    """Tag invalide (source crypto), rotation ordonnee par le SOC (crypto), message bloque par l'IA (client)."""
    tag = ev(clock, "crypto", "GCM_AUTH_FAIL", {"user_id": BOB, "username": None, "ip": None},
             {"user_id": ALICE, "conversation_id": CONV},
             {"message_id": str(uuid.uuid4()), "mode": "GCM", "key_id": "k_56051874", "counter": 7}, "high")
    rot = ev(clock, "crypto", "KEY_ROTATED", {"user_id": ALICE, "username": "alice", "ip": None},
             {"user_id": BOB, "conversation_id": CONV}, {"key_id": "k_56051874", "bits": 256, "reason": "soc_order"}, "info")
    blk = ev(clock, "client", "MESSAGE_BLOCKED", {"user_id": ALICE, "username": "alice", "ip": None},
             {"user_id": BOB, "conversation_id": CONV},
             {"message_id": str(uuid.uuid4()), "score": 0.94, "label": "Phishing", "text_length": 38,
              "reason_codes": ["URL_BRAND_IMITATION", "URL_HOMOGLYPH"]}, "medium")
    for e in (tag, rot, blk):
        assert send(client, e).status_code == 202, e["event_type"]


def test_champs_autorises_key_id_text_length_reason_codes_pas_refuses_par_sous_chaine(client, clock):
    e = ev(clock, "client", "WARNING_SHOWN", {"user_id": ALICE, "username": "alice", "ip": None},
           {"user_id": BOB, "conversation_id": CONV},
           {"message_id": str(uuid.uuid4()), "score": 0.5, "label": "Suspicious", "text_length": 12,
            "reason_codes": ["TEXT_URGENCY"], "key_id": "k_1", "url_domains": ["exemple.com"]})
    assert send(client, e).status_code == 202


def test_heartbeat_du_service_ia_acteur_vide(client, clock):
    e = ev(clock, "phishing", "HEARTBEAT", {"user_id": None, "username": None, "ip": None}, None,
           {"model_version": "rules-0.1"}, "info")
    del e["target"]
    assert send(client, e).status_code == 202


def test_r004_avec_les_tags_du_client_receveur(client, clock):
    for _ in range(3):
        send(client, ev(clock, "crypto", "CMAC_AUTH_FAIL", {"user_id": BOB, "username": None, "ip": None},
                        {"user_id": ALICE, "conversation_id": CONV}, {"mode": "CMAC", "counter": 7}))
        clock.advance(1)
    a = rule_alerts(client, "R004")
    assert len(a) == 1 and a[0]["severity"] == "high" and a[0]["conversation_id"] == CONV


def test_r007_et_verrouillage_de_l_expediteur_par_les_evenements_de_l_ia(client, clock, backend):
    for victime in ("u_v1", "u_v2", "u_v3"):
        send(client, ev(clock, "phishing", "PHISHING_DETECTED", {"user_id": "u_9z", "username": None, "ip": None},
                        {"user_id": victime, "conversation_id": f"conv_u_9z_{victime}"},
                        {"message_id": str(uuid.uuid4()), "score": 0.94, "label": "Phishing",
                         "reason_codes": ["URL_HOMOGLYPH"], "url_domains": ["micros0ft-login.com"], "text_length": 40}))
        clock.advance(1)
    a = rule_alerts(client, "R007")
    assert len(a) == 1 and a[0]["entity_user_id"] == "u_9z"
    assert ("lock", "u_9z") in backend.calls


def test_r010_et_r011_avec_les_evenements_du_client(client, clock):
    for _ in range(3):
        send(client, ev(clock, "crypto", "KEY_EXCHANGE_FAIL", {"user_id": ALICE, "username": None, "ip": None},
                        {"user_id": BOB, "conversation_id": CONV}, {"key_id": "k_1"}))
        send(client, ev(clock, "client", "USER_OVERRODE_WARNING", {"user_id": ALICE, "username": "alice", "ip": None},
                        {"user_id": BOB, "conversation_id": CONV},
                        {"message_id": str(uuid.uuid4()), "score": 0.7, "label": "Suspicious"}))
        clock.advance(1)
    assert len(rule_alerts(client, "R010")) == 1 and len(rule_alerts(client, "R011")) == 1
