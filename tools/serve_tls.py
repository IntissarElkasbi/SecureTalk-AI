r"""Lance un service (backend, soc ou ml) en HTTPS avec TLS 1.3 IMPOSE (TLS 1.2 et moins refuses).

    python tools\serve_tls.py soc        (port 8002)
    python tools\serve_tls.py backend    (port 8000)
    python tools\serve_tls.py ml         (port 8001)
    options : --port N   --host H   --http (pour revenir au HTTP simple)

Prerequis : python tools\make_certs.py  (cree le dossier certs\).
Les clients doivent faire confiance a certs\ca.pem : voir README_HTTPS.md (variable SECURETALK_CA / SSL_CERT_FILE).
"""
import argparse
import os
import ssl
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
SERVICES = {"backend": ("backend", "app.main:app", 8000), "soc": ("soc", "app.main:app", 8002),
            "ml": ("ml", "service.main:app", 8001)}


def contexte_tls13_ok(config):
    """uvicorn construit le contexte SSL ; on y impose TLS 1.3 minimum."""
    config.load()
    if config.ssl is None:
        raise SystemExit("TLS non charge : certificat ou cle illisible")
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
    return config


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("service", choices=sorted(SERVICES))
    ap.add_argument("--port", type=int)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--http", action="store_true", help="HTTP simple (sans TLS)")
    a = ap.parse_args()
    dossier, cible, port_defaut = SERVICES[a.service]
    port = a.port or port_defaut
    os.chdir(RACINE / dossier)
    sys.path.insert(0, str(RACINE / dossier))
    import uvicorn

    if a.http:
        print(f"[{a.service}] HTTP simple sur http://{a.host}:{port}")
        uvicorn.run(cible, host=a.host, port=port)
        return
    certs = RACINE / "certs"
    if not (certs / "server.pem").is_file() or not (certs / "server.key").is_file():
        raise SystemExit("Certificats absents : lancez d'abord  python tools\\make_certs.py")
    config = uvicorn.Config(cible, host=a.host, port=port, ssl_certfile=str(certs / "server.pem"),
                            ssl_keyfile=str(certs / "server.key"))
    contexte_tls13_ok(config)
    print(f"[{a.service}] HTTPS (TLS 1.3 impose) sur https://{a.host}:{port}")
    uvicorn.Server(config).run()


if __name__ == "__main__":
    main()
