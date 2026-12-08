"""CMAC par défaut, clé privée en CBC+CMAC, URLs du SOC, HTTPS."""
import base64
import json

import pytest

import config
import policy
import soc_events
import storage

PEM = "-----BEGIN PRIVATE KEY-----\nABCDEF\n-----END PRIVATE KEY-----"


@pytest.fixture
def tmp_store(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "user_dir", lambda u: (tmp_path / u).mkdir(exist_ok=True) or tmp_path / u)
    return tmp_path


def test_politique_par_defaut_sans_gcm():
    assert policy.load()["allow_gcm"] is False
    assert policy.DEFAULT["allow_gcm"] is False


def test_cle_privee_chiffree_en_cbc_cmac(tmp_store):
    storage.save_private_key("alice", PEM, "motdepasse12")
    blob = json.loads((tmp_store / "alice" / "private.pem.enc").read_text())
    assert blob["v"] == 2 and blob["cipher"] == "AES-256-CBC+CMAC" and "nonce" not in blob
    assert storage.load_private_key("alice", "motdepasse12") == PEM


def test_cle_privee_modifiee_ou_mauvais_mot_de_passe_refuse(tmp_store):
    storage.save_private_key("alice", PEM, "motdepasse12")
    f = tmp_store / "alice" / "private.pem.enc"
    d = json.loads(f.read_text())
    ct = bytearray(base64.b64decode(d["ct"]))
    ct[0] ^= 1                                       # un seul bit modifie : le tag CMAC doit refuser
    d["ct"] = base64.b64encode(bytes(ct)).decode()
    f.write_text(json.dumps(d))
    with pytest.raises(storage.WrongPassword):
        storage.load_private_key("alice", "motdepasse12")
    storage.save_private_key("alice", PEM, "motdepasse12")
    with pytest.raises(storage.WrongPassword):
        storage.load_private_key("alice", "mauvais-mot-de-passe")


def test_ancien_fichier_gcm_lu_puis_migre_en_cbc_cmac(tmp_store):
    pytest.importorskip("cryptography")
    import os
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(storage._scrypt("motdepasse12", salt, 32)).encrypt(nonce, PEM.encode(), storage._AAD)
    b = lambda x: base64.b64encode(x).decode()  # noqa: E731
    (tmp_store / "bob").mkdir()
    (tmp_store / "bob" / "private.pem.enc").write_text(json.dumps(
        {"v": 1, "kdf": "scrypt-n14-r8-p1", "salt": b(salt), "nonce": b(nonce), "ct": b(ct)}))
    assert storage.load_private_key("bob", "motdepasse12") == PEM
    assert json.loads((tmp_store / "bob" / "private.pem.enc").read_text())["v"] == 2
    assert storage.load_private_key("bob", "motdepasse12") == PEM


@pytest.mark.parametrize("valeur", ["http://127.0.0.1:8002", "http://127.0.0.1:8002/", "http://127.0.0.1:8002/soc/events",
                                    "https://127.0.0.1:8002/soc/events/"])
def test_soc_url_base_ou_complete(valeur, tmp_path):
    e = soc_events.SocEmitter(mode="file", url=valeur, base_dir=tmp_path, async_=False)
    assert e.url == config.soc_base(valeur) + "/soc/events" and e.url.count("/soc/events") == 1


def test_ws_thread_https_utilise_le_certificat_de_l_autorite_locale():
    from ui.ws_thread import WsThread
    assert WsThread("ws://127.0.0.1:8000/ws?token=x")._tls() == {}
    ctx = WsThread("wss://127.0.0.1:8000/ws?token=x")._tls()["ssl"]
    import ssl
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True     # jamais d'ignorer la verification
