"""contracts/soc_emitter.py (partage avec le client et le service IA) doit etre compatible avec ce SOC."""
import importlib.util
import json
from pathlib import Path

import pytest

from app.schemas import SOURCE_EVENT_TYPES
from conftest import KEYS

CHEMIN = Path(__file__).resolve().parents[2] / "contracts" / "soc_emitter.py"
pytestmark = pytest.mark.skipif(not CHEMIN.is_file(), reason="contracts/soc_emitter.py introuvable")


@pytest.fixture
def em(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("soc_emitter", CHEMIN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setenv("EVENTS_PENDING_FILE", str(tmp_path / "pending.jsonl"))
    monkeypatch.setenv("EVENTS_REJECTED_FILE", str(tmp_path / "rejected.jsonl"))
    for k, v in KEYS.items():
        monkeypatch.setenv(f"SOC_KEY_{k.upper()}", v)
    mod.set_transport(None)
    yield mod
    mod.set_transport(None)


def test_tous_les_types_du_contrat_sont_acceptes_par_le_soc(em, client):
    """Chaque (source, type) du tableau 2.3 : l'evenement construit par l'emetteur est accepte (202) par le SOC."""
    em.set_transport(lambda ev: statuts.append(
        client.post("/soc/events", json=ev, headers={"X-API-Key": KEYS[ev["source"]]}).status_code))
    statuts = []
    n = 0
    for source, types in SOURCE_EVENT_TYPES.items():
        for t in sorted(types):
            ev = em.emit_event(source, t, actor={"user_id": "u_1", "username": "alice", "ip": "203.0.113.9"},
                               target={"user_id": "u_2", "conversation_id": "conv_u_1_u_2"})
            assert ev is not None, (source, t)
            n += 1
    assert len(statuts) == n and set(statuts) == {202}


def test_champ_interdit_refuse_cote_emetteur(em):
    vus = []
    em.set_transport(vus.append)
    assert em.emit_event("auth", "LOGIN_FAIL", actor={"username": "a"}, details={"text": "secret"}) is None
    assert em.emit_event("auth", "LOGIN_FAIL", actor={"username": "a"}, details={"x": {"password": "p"}}) is None
    assert vus == []


def test_ne_leve_jamais_d_exception(em):
    assert em.emit_event("source-bidon", "LOGIN_FAIL") is None
    assert em.emit_event("auth", "LOGIN_FAIL", severity="enorme") is None
    em.set_transport(lambda ev: 1 / 0)
    assert em.emit_event("auth", "LOGIN_FAIL", actor={"username": "a"}) is not None


def test_soc_injoignable_evenement_mis_en_file(em, monkeypatch, tmp_path):
    monkeypatch.setenv("SOC_URL", "http://127.0.0.1:9/soc/events")          # port ferme
    ev = em.emit_event("auth", "LOGIN_FAIL", actor={"username": "alice", "ip": "203.0.113.9"})
    assert em.flush(10)
    lignes = (tmp_path / "pending.jsonl").read_text().splitlines()
    assert json.loads(lignes[0])["event_id"] == ev["event_id"]


def test_mode_file_sans_reseau(em, monkeypatch, tmp_path):
    monkeypatch.setenv("SOC_EMIT_MODE", "file")
    em.emit_event("relay", "HEARTBEAT")
    assert em.flush(10) and len((tmp_path / "pending.jsonl").read_text().splitlines()) == 1


def test_renvoi_des_evenements_en_attente(em, client, tmp_path):
    for i in range(3):
        em._ecrire_pending(em.build_event("auth", "LOGIN_FAIL", actor={"username": f"u{i}"}))
    bilan = em.replay_pending(post=lambda ev: None)                          # SOC injoignable : tout reste
    assert bilan == {"envoyes": 0, "rejetes": 0, "restants": 3}
    codes = iter([202, 400, 503])
    bilan = em.replay_pending(post=lambda ev: next(codes))
    assert bilan == {"envoyes": 1, "rejetes": 1, "restants": 1}
    assert len((tmp_path / "rejected.jsonl").read_text().splitlines()) == 1
    bilan = em.replay_pending(post=lambda ev: client.post("/soc/events", json=ev, headers={"X-API-Key": KEYS["auth"]}).status_code)
    assert bilan["envoyes"] == 1 and not (tmp_path / "pending.jsonl").exists()


def test_identique_a_la_copie_du_backend():
    copie = Path(__file__).resolve().parents[2] / "backend" / "app" / "soc_client.py"
    if copie.is_file() and "def emit_event(source, event_type, severity=None" in copie.read_text(encoding="utf-8"):
        assert copie.read_bytes() == CHEMIN.read_bytes()
