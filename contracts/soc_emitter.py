"""emit_event : envoi d'un evenement au SOC (guide 2.4).

Ce fichier est IDENTIQUE a contracts/soc_emitter.py (le client et le service IA
le copient). Il n'utilise que la bibliotheque standard de Python.

Regles respectees :
  - l'envoi ne bloque JAMAIS l'application et ne la fait JAMAIS planter
    (file d'attente + thread d'arriere-plan, timeout de 1 seconde, tout est attrape) ;
  - si le SOC est injoignable, l'evenement est ecrit dans events_pending.jsonl ;
  - la cle API est choisie selon la source : SOC_KEY_AUTH, SOC_KEY_RELAY, ... ;
  - aucun champ interdit (guide 2.9) : message, text, plaintext, content, body, key,
    session_key, private_key, password, token, ciphertext.

Variables d'environnement (toutes facultatives) :
  SOC_URL              (defaut http://localhost:8002/soc/events)
  SOC_EMIT_MODE        http (defaut) | file  (file = ecrit seulement dans le fichier, SOC pas pret)
  EVENTS_PENDING_FILE  (defaut events_pending.jsonl)
  EVENTS_REJECTED_FILE (defaut events_rejected.jsonl)
"""
import json
import logging
import os
import queue
import sys
import threading
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

log = logging.getLogger("securetalk.soc")

DEFAULT_SOC_URL = "http://localhost:8002/soc/events"
SOURCES = ("auth", "relay", "crypto", "phishing", "client")
SEVERITIES = ("info", "low", "medium", "high", "critical")
FORBIDDEN_FIELDS = frozenset({
    "message", "text", "plaintext", "content", "body", "key",
    "session_key", "private_key", "password", "token", "ciphertext",
})

# Gravite par defaut (guide 2.3)
DEFAULT_SEVERITY = {
    "REGISTER_SUCCESS": "info", "LOGIN_SUCCESS": "info", "LOGIN_FAIL": "low", "LOGOUT": "info",
    "SESSION_EXPIRED": "info", "ACCOUNT_LOCKED": "medium", "ACCOUNT_UNLOCKED": "info",
    "PACKET_ROUTED": "info", "MESSAGE_DELIVERED": "info", "PACKET_REJECTED_UNAUTH": "medium",
    "RATE_LIMIT_EXCEEDED": "medium", "HEARTBEAT": "info", "PACKET_REJECTED_DUPLICATE": "medium",
    "GCM_AUTH_FAIL": "high", "CMAC_AUTH_FAIL": "high", "REPLAY_DETECTED": "high",
    "KEY_EXCHANGE_FAIL": "high", "KEY_ROTATED": "info",
    "MESSAGE_SCANNED_SAFE": "info", "SUSPICIOUS_MESSAGE": "low", "PHISHING_DETECTED": "medium",
    "MESSAGE_BLOCKED": "medium", "WARNING_SHOWN": "low", "USER_OVERRODE_WARNING": "low",
}

_file_lock = threading.Lock()
_transport = None            # remplace l'envoi reel (tests) : fonction(evenement)


def _now_z():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def find_forbidden(obj, chemin=""):
    """Retourne le chemin du premier champ interdit trouve (recherche recursive), sinon None."""
    if isinstance(obj, dict):
        for cle, valeur in obj.items():
            if str(cle).lower() in FORBIDDEN_FIELDS:
                return f"{chemin}.{cle}".lstrip(".")
            trouve = find_forbidden(valeur, f"{chemin}.{cle}")
            if trouve:
                return trouve
    elif isinstance(obj, (list, tuple)):
        for i, valeur in enumerate(obj):
            trouve = find_forbidden(valeur, f"{chemin}[{i}]")
            if trouve:
                return trouve
    return None


def build_event(source, event_type, severity=None, actor=None, target=None, details=None):
    """Construit un Event conforme au contrat 2.2 (ou leve ValueError)."""
    if source not in SOURCES:
        raise ValueError("source inconnue")
    severity = severity or DEFAULT_SEVERITY.get(event_type, "info")
    if severity not in SEVERITIES:
        raise ValueError("severity inconnue")
    actor = dict(actor or {})
    target = dict(target or {})
    evenement = {
        "event_id": str(uuid.uuid4()),
        "timestamp": _now_z(),
        "source": source,
        "event_type": event_type,
        "severity": severity,
        "actor": {"user_id": actor.get("user_id"), "username": actor.get("username"),
                  "ip": actor.get("ip")},
        "target": {"user_id": target.get("user_id"), "conversation_id": target.get("conversation_id")},
        "details": dict(details or {}),
    }
    interdit = find_forbidden(evenement)
    if interdit:
        raise ValueError(f"champ interdit : {interdit}")
    return evenement


# ---------------------------------------------------------------- fichiers
def _chemin(variable, defaut):
    return os.environ.get(variable, defaut)


def _ecrire(fichier, evenement):
    try:
        with _file_lock:
            with open(fichier, "a", encoding="utf-8") as f:
                f.write(json.dumps(evenement, ensure_ascii=False) + "\n")
    except Exception as err:                                  # jamais d'exception vers l'appelant
        log.error("Impossible d'ecrire %s : %s", fichier, type(err).__name__)


def _ecrire_pending(evenement):
    _ecrire(_chemin("EVENTS_PENDING_FILE", "events_pending.jsonl"), evenement)


# ---------------------------------------------------------------- HTTP
def _soc_url():
    """SOC_URL peut etre « http://hote:8002 » ou « http://hote:8002/soc/events »."""
    url = os.environ.get("SOC_URL", DEFAULT_SOC_URL).strip().rstrip("/")
    return url if url.endswith("/soc/events") else url + "/soc/events"


def _post(evenement, timeout=1.0):
    """POST /soc/events. Retourne le code HTTP, ou None si le SOC est injoignable."""
    cle = os.environ.get("SOC_KEY_" + evenement["source"].upper(), "")
    if not cle:
        return None
    requete = urllib.request.Request(
        _soc_url(),
        data=json.dumps(evenement, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": cle},
        method="POST",
    )
    try:
        with urllib.request.urlopen(requete, timeout=timeout) as reponse:
            return reponse.status
    except urllib.error.HTTPError as err:
        return err.code
    except Exception:
        return None


def _livrer(evenement):
    if _transport is not None:
        _transport(evenement)
        return
    if os.environ.get("SOC_EMIT_MODE", "http").lower() == "file":
        _ecrire_pending(evenement)
        return
    if _post(evenement) != 202:
        _ecrire_pending(evenement)


# ---------------------------------------------------------------- file d'attente
_file = queue.Queue(maxsize=1000)
_thread = None
_thread_lock = threading.Lock()


def _travailleur():
    while True:
        evenement = _file.get()
        try:
            _livrer(evenement)
        except Exception as err:
            log.error("Echec d'envoi d'un evenement : %s", type(err).__name__)
        finally:
            _file.task_done()


def _demarrer():
    global _thread
    with _thread_lock:
        if _thread is None or not _thread.is_alive():
            _thread = threading.Thread(target=_travailleur, name="soc-emitter", daemon=True)
            _thread.start()


def emit_event(source, event_type, severity=None, actor=None, target=None, details=None):
    """Envoie un evenement au SOC SANS bloquer. Ne leve jamais d'exception.

    Retourne l'evenement construit (utile pour les tests), ou None s'il est refuse.
    """
    try:
        evenement = build_event(source, event_type, severity, actor, target, details)
    except Exception as err:
        log.error("Evenement refuse (%s) : %s", event_type, err)
        return None
    try:
        if _transport is not None:
            _livrer(evenement)
        else:
            _demarrer()
            try:
                _file.put_nowait(evenement)
            except queue.Full:
                _ecrire_pending(evenement)
    except Exception as err:
        log.error("Echec d'envoi (%s) : %s", event_type, type(err).__name__)
    return evenement


def flush(timeout=5.0):
    """Attend que la file d'attente soit videe (utile avant d'arreter le programme / en test)."""
    import time
    fin = time.monotonic() + timeout
    while time.monotonic() < fin:
        if _file.unfinished_tasks == 0:
            return True
        time.sleep(0.01)
    return False


def set_transport(fonction):
    """Tests : remplace l'envoi reseau par fonction(evenement) appelee tout de suite. None = normal."""
    global _transport
    _transport = fonction


# ---------------------------------------------------------------- renvoi des evenements en attente
def replay_pending(limite=200, post=None):
    """Renvoie les evenements de events_pending.jsonl.

    202 -> supprime ; 400 -> deplace dans events_rejected.jsonl (ne sera jamais accepte) ;
    autre / SOC injoignable -> reste dans le fichier. Retourne un petit bilan.
    """
    post = post or _post
    fichier = _chemin("EVENTS_PENDING_FILE", "events_pending.jsonl")
    bilan = {"envoyes": 0, "rejetes": 0, "restants": 0}
    with _file_lock:
        if not os.path.isfile(fichier):
            return bilan
        try:
            with open(fichier, "r", encoding="utf-8") as f:
                lignes = [l for l in f.read().splitlines() if l.strip()]
        except OSError:
            return bilan
        gardees, rejetees, soc_arrete = [], [], False
        for i, ligne in enumerate(lignes):
            if soc_arrete or i >= limite:
                gardees.append(ligne)
                continue
            try:
                evenement = json.loads(ligne)
                code = post(evenement)
            except Exception:
                gardees.append(ligne)
                continue
            if code == 202:
                bilan["envoyes"] += 1
            elif code == 400:
                rejetees.append(ligne)
                bilan["rejetes"] += 1
            else:
                gardees.append(ligne)
                if code is None:
                    soc_arrete = True                       # SOC injoignable : inutile d'insister
        try:
            if rejetees:
                with open(_chemin("EVENTS_REJECTED_FILE", "events_rejected.jsonl"), "a", encoding="utf-8") as f:
                    f.write("\n".join(rejetees) + "\n")
            if gardees:
                with open(fichier, "w", encoding="utf-8") as f:
                    f.write("\n".join(gardees) + "\n")
            else:
                os.remove(fichier)
        except OSError as err:
            log.error("Mise a jour de %s impossible : %s", fichier, type(err).__name__)
        bilan["restants"] = len(gardees)
    return bilan


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "replay":
        print(replay_pending())
    else:
        print("Usage : python soc_client.py replay   (renvoie events_pending.jsonl au SOC)")
