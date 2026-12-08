"""TLS 1.3 impose : un client TLS 1.2 est refuse, un client TLS 1.3 qui fait confiance a l'autorite locale est accepte."""
import importlib.util
import socket
import ssl
import threading
import time
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(not (RACINE / "tools" / "make_certs.py").is_file(), reason="tools/ introuvable")
crypto = pytest.importorskip("cryptography")


def charger(nom):
    spec = importlib.util.spec_from_file_location(nom, RACINE / "tools" / f"{nom}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


async def app_minimale(scope, receive, send):
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"ok"})


@pytest.fixture
def serveur(tmp_path):
    import uvicorn
    mc = charger("make_certs")
    mc.CERTS = tmp_path
    assert mc.main() == 0
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    config = uvicorn.Config(app_minimale, host="127.0.0.1", port=port, log_level="error",
                            ssl_certfile=str(tmp_path / "server.pem"), ssl_keyfile=str(tmp_path / "server.key"))
    charger("serve_tls").contexte_tls13_ok(config)
    srv = uvicorn.Server(config)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield port, tmp_path / "ca.pem"
    srv.should_exit = True
    t.join(5)


def contexte(ca, maxi=None):
    c = ssl.create_default_context(cafile=str(ca))
    if maxi:
        c.maximum_version = maxi
    return c


def test_tls13_accepte_certificat_verifie(serveur):
    port, ca = serveur
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        with contexte(ca).wrap_socket(sock, server_hostname="127.0.0.1") as tls:
            assert tls.version() == "TLSv1.3"
            assert tls.cipher()[0].startswith("TLS_")


def test_tls12_refuse(serveur):
    port, ca = serveur
    with pytest.raises(ssl.SSLError):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            contexte(ca, ssl.TLSVersion.TLSv1_2).wrap_socket(sock, server_hostname="127.0.0.1")


def test_sans_la_bonne_autorite_refuse(serveur, tmp_path):
    port, _ = serveur
    autre = charger("make_certs")
    autre.CERTS = tmp_path / "autre"
    autre.main()
    with pytest.raises(ssl.SSLCertVerificationError):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            contexte(autre.CERTS / "ca.pem").wrap_socket(sock, server_hostname="127.0.0.1")


def test_cle_privee_de_l_autorite_jamais_ecrite(serveur):
    _, ca = serveur
    assert sorted(p.name for p in ca.parent.iterdir()) == ["ca.pem", "server.key", "server.pem"]
