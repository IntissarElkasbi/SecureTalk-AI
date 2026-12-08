"""Réglages du client (ports par défaut du guide, section 1).

Surchargeables par variables d'environnement ou par le fichier .env (racine du dépôt ou client/) :
BACKEND_URL, ML_URL, SOC_URL (adresse de base OU adresse complète .../soc/events), SECURETALK_CA.
Pour HTTPS/TLS 1.3 : https://127.0.0.1:8000 ... et SECURETALK_CA = certs/ca.pem (voir tools/make_certs.py).
"""
import os
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent


def _dotenv():
    valeurs = {}
    for f in (_ROOT / ".env", _HERE / ".env"):
        try:
            brut = f.read_bytes()
        except OSError:
            continue
        texte = brut.decode("utf-16") if brut[:2] in (b"\xff\xfe", b"\xfe\xff") else brut.decode("utf-8-sig", "replace")
        for ligne in texte.splitlines():
            ligne = ligne.strip()
            if ligne and not ligne.startswith("#") and "=" in ligne:
                k, v = ligne.split("=", 1)
                valeurs[k.strip()] = v.strip().strip('"').strip("'")
    return valeurs


_ENV = _dotenv()


def _get(nom, defaut):
    return os.environ.get(nom) or _ENV.get(nom) or defaut


def soc_base(url):
    """SOC_URL peut etre « http://hote:8002 » ou « http://hote:8002/soc/events » : on garde la base."""
    url = url.strip().rstrip("/")
    return url[:-len("/soc/events")] if url.endswith("/soc/events") else url


BACKEND_URL = _get("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")
ML_URL = _get("ML_URL", "http://127.0.0.1:8001").rstrip("/")
SOC_URL = soc_base(_get("SOC_URL", "http://127.0.0.1:8002"))
CONTRACT_VERSION = "1.0"
HTTP_TIMEOUT = 5  # secondes
ML_TIMEOUT = 2  # secondes (guide 2.10)

# HTTPS : certificat de l'autorité locale (jamais verify=False : ça annulerait toute la protection)
_ca = _get("SECURETALK_CA", "")
if not _ca and any(u.startswith("https://") for u in (BACKEND_URL, ML_URL, SOC_URL)) and (_ROOT / "certs" / "ca.pem").is_file():
    _ca = str(_ROOT / "certs" / "ca.pem")
CA_FILE = _ca
VERIFY = CA_FILE or True
if CA_FILE:                        # les outils (requests, websockets, urllib) lisent ces variables
    os.environ.setdefault("SSL_CERT_FILE", CA_FILE)
    os.environ.setdefault("REQUESTS_CA_BUNDLE", CA_FILE)
