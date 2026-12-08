"""Simulateur d'attaques du SOC (guide 6.17) : sans lui, on ne peut ni tester ni faire de demonstration.

  python attacks.py brute_force --user alice
  python attacks.py spraying --ip 203.0.113.9
  python attacks.py brute_then_success --user alice
  python attacks.py replay --conversation conv_u_1a_u_2b
  python attacks.py tag_tamper --conversation conv_u_1a_u_2b
  python attacks.py phishing_campaign --sender u_9z --victims 4
  python attacks.py flood --user u_1a
  python attacks.py silence --source relay
  python attacks.py normal_traffic --minutes 5          (ajoutez --fast pour aller vite)
  python attacks.py privacy_violation                   (doit etre REFUSE par le PrivacyGuard)
  + unauth_burst, spoof, duplicate, key_exchange_fail, ignored_warnings

Deux modes :
  - direct (defaut) : envoie des Event a /soc/events (marche SANS backend) ;
  - --real          : appelle les VRAIS endpoints du backend (brute_force, brute_then_success, spraying,
                      flood, unauth_burst, spoof) ; le backend emet alors ses propres evenements.
Les cles API sont lues dans le fichier .env (SOC_KEY_AUTH, SOC_KEY_RELAY, ...).
"""
import argparse
import os
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

SOURCE_OF = {
    "LOGIN_FAIL": "auth", "LOGIN_SUCCESS": "auth", "LOGOUT": "auth", "HEARTBEAT": "auth",
    "PACKET_ROUTED": "relay", "MESSAGE_DELIVERED": "relay", "PACKET_REJECTED_UNAUTH": "relay", "PACKET_REJECTED_DUPLICATE": "relay",
    "RATE_LIMIT_EXCEEDED": "relay", "GCM_AUTH_FAIL": "crypto", "CMAC_AUTH_FAIL": "crypto",
    "REPLAY_DETECTED": "crypto", "KEY_EXCHANGE_FAIL": "crypto", "PHISHING_DETECTED": "phishing",
    "MESSAGE_SCANNED_SAFE": "phishing", "USER_OVERRODE_WARNING": "client",
}


def load_env():
    """Lit .env (soc/ puis racine du depot). Accepte le BOM et l'UTF-16 (PowerShell)."""
    ici = Path(__file__).resolve().parent
    for dossier in (ici.parent, ici.parent.parent):
        f = dossier / ".env"
        if f.is_file():
            brut = f.read_bytes()
            texte = brut.decode("utf-16") if brut.startswith((b"\xff\xfe", b"\xfe\xff")) else brut.decode("utf-8-sig")
            for ligne in texte.splitlines():
                ligne = ligne.strip()
                if ligne and not ligne.startswith("#") and "=" in ligne:
                    k, v = ligne.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SocSender:
    """Mode direct : envoie des evenements au SOC avec la cle de leur source."""

    def __init__(self, base_url="http://127.0.0.1:8002", keys=None, client=None, sleep=time.sleep):
        self.base_url = base_url.rstrip("/")
        self.keys = keys or {s: os.environ.get(f"SOC_KEY_{s.upper()}", "") for s in
                             ("auth", "relay", "crypto", "phishing", "client")}
        self.client = client or httpx.Client(timeout=5)
        self.sleep = sleep
        self.sent, self.statuses = 0, []

    def event(self, event_type, source=None, username=None, user_id=None, ip=None, target_user=None,
              conversation=None, details=None, minutes_ago=0, severity=None, extra=None):
        source = source or SOURCE_OF[event_type]
        corps = {
            "event_id": str(uuid.uuid4()),
            "timestamp": iso(datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)),
            "source": source, "event_type": event_type,
            "actor": {"user_id": user_id, "username": username, "ip": ip},
            "target": {"user_id": target_user, "conversation_id": conversation},
            "details": details or {},
        }
        if severity:
            corps["severity"] = severity
        if extra:
            corps.update(extra)
        r = self.client.post(f"{self.base_url}/soc/events", json=corps,
                             headers={"X-API-Key": self.keys.get(source, ""), "X-Contract-Version": "1.0"})
        self.sent += 1
        self.statuses.append(r.status_code)
        return r


# ---------------------------------------------------------------------- scenarios en mode direct
def brute_force(s, user="alice", user_id=None, ip="203.0.113.9", n=5):
    for i in range(n):
        s.event("LOGIN_FAIL", username=user, ip=ip, target_user=user_id,
                details={"reason": "bad_password", "attempt_number": i + 1})
        s.sleep(0.05)
    return f"{n} LOGIN_FAIL sur {user} depuis {ip} (R001 attendue)"


def spraying(s, ip="203.0.113.9", n=6):
    for i in range(n):
        s.event("LOGIN_FAIL", username=f"user{i}", ip=ip, details={"reason": "bad_password"})
    return f"{n} noms differents depuis {ip} (R002 attendue)"


def brute_then_success(s, user="alice", user_id=None, ip="203.0.113.9"):
    brute_force(s, user, user_id, ip, 5)
    s.event("LOGIN_SUCCESS", username=user, user_id=user_id, ip=ip, target_user=user_id)
    return f"5 echecs puis une connexion reussie sur {user} (R001 puis R003 critique attendues)"


def replay(s, conversation="conv_u_1a_u_2b", user_id="u_2b"):
    s.event("REPLAY_DETECTED", user_id=user_id, conversation=conversation, details={"counter": 7, "last_counter": 9})
    return f"REPLAY_DETECTED sur {conversation} (R005 attendue, rotation forcee)"


def tag_tamper(s, conversation="conv_u_1a_u_2b", user_id="u_2b", n=3):
    """Tag CMAC invalide (message modifie en transit) : emis par le client du RECEVEUR."""
    for _ in range(n):
        s.event("CMAC_AUTH_FAIL", user_id=user_id, target_user="u_2b", conversation=conversation,
                details={"mode": "CMAC", "counter": 7})
    return f"{n} CMAC_AUTH_FAIL sur {conversation} (R004 medium puis high attendue)"


def duplicate(s, user_id="u_1a", conversation="conv_u_1a_u_2b"):
    s.event("PACKET_REJECTED_DUPLICATE", user_id=user_id, ip="203.0.113.50", target_user="u_2b", conversation=conversation,
            details={"message_id": str(uuid.uuid4()), "mode": "CMAC", "counter": 4})
    return f"paquet deja relaye renvoye par {user_id} (409) : R005 attendue, rotation forcee de {conversation}"


def phishing_campaign(s, sender="u_9z", victims=4):
    for i in range(victims):
        s.event("PHISHING_DETECTED", user_id=sender, target_user=f"u_victime{i}",
                details={"score": 0.94, "label": "Phishing", "reasons": ["url_homoglyph"]})
    return f"{sender} -> {victims} victimes (R006 et R007 attendues)"


def flood(s, user_id="u_1a", n=4):
    for _ in range(n):
        s.event("RATE_LIMIT_EXCEEDED", user_id=user_id, ip="198.51.100.7", details={"limit": 30})
    return f"{n} depassements de debit par {user_id} (R009 attendue)"


def unauth_burst(s, ip="198.51.100.7", n=6):
    for _ in range(n):
        s.event("PACKET_REJECTED_UNAUTH", ip=ip, details={"reason": "invalid_token"})
    return f"{n} paquets non authentifies depuis {ip} (R008 attendue)"


def spoof(s, user_id="u_1a", claimed="u_2b"):
    s.event("PACKET_REJECTED_UNAUTH", user_id=user_id, ip="203.0.113.50",
            details={"reason": "sender_mismatch", "claimed_sender_id": claimed})
    return f"{user_id} usurpe {claimed} (R013 attendue : le coupable est {user_id})"


def key_exchange_fail(s, conversation="conv_u_1a_u_2b", user_id="u_2b", n=3):
    for _ in range(n):
        s.event("KEY_EXCHANGE_FAIL", user_id=user_id, conversation=conversation, details={"reason": "unwrap_failed"})
    return f"{n} KEY_EXCHANGE_FAIL (R010 attendue)"


def ignored_warnings(s, user_id="u_1a", n=3):
    for _ in range(n):
        s.event("USER_OVERRODE_WARNING", user_id=user_id, details={"label": "Phishing"})
    return f"{n} avertissements ignores (R011 attendue, gravite low)"


def silence(s, source="relay"):
    s.event("HEARTBEAT", source=source, details={}, minutes_ago=10, extra={"actor": {"user_id": None, "username": "backend", "ip": None}})
    return (f"Dernier HEARTBEAT de '{source}' date d'il y a 10 minutes. Lancez la verification : "
            f"POST /soc/admin/check-absence (ou attendez la tache periodique) -> R012 attendue")


def normal_traffic(s, minutes=5, fast=False):
    """Trafic NORMAL : ne doit declencher AUCUNE alerte (mesure des faux positifs)."""
    pause = 0 if fast else 60 / 12
    users = ["alice", "bob", "carol"]
    conv = "conv_u_1a_u_2b"
    for m in range(int(minutes)):
        for src in ("auth", "relay", "phishing"):
            s.event("HEARTBEAT", source=src, details={}, extra={"actor": {"user_id": None, "username": "svc", "ip": None}})
        for i, u in enumerate(users):
            s.event("LOGIN_SUCCESS", username=u, user_id=f"u_{i}", ip=f"192.0.2.{10 + i}", target_user=f"u_{i}")
            s.sleep(pause)
        for _ in range(3):
            s.event("MESSAGE_SCANNED_SAFE", user_id="u_1a", conversation=conv, details={"score": 0.02, "label": "Safe"})
            s.event("PACKET_ROUTED", user_id="u_1a", ip="192.0.2.10", target_user="u_2b", conversation=conv,
                    details={"mode": "CMAC", "counter": m * 3 + 1})
            s.event("MESSAGE_DELIVERED", user_id="u_2b", ip="192.0.2.11", target_user="u_1a", conversation=conv)
            s.sleep(pause)
        if m % 2 == 0:                                   # une faute de frappe de temps en temps : rien d'anormal
            s.event("LOGIN_FAIL", username=users[m % 3], ip=f"192.0.2.{10 + m % 3}", details={"reason": "bad_password"})
        s.event("LOGOUT", username="carol", user_id="u_2", ip="192.0.2.12", target_user="u_2")
    return f"{minutes} minute(s) de trafic normal (aucune alerte attendue)"


def privacy_violation(s):
    r = s.event("LOGIN_FAIL", username="alice", ip="203.0.113.9", details={"text": "Bonjour, ceci est un message prive"})
    ok = r.status_code == 400 and r.json().get("error") == "PRIVACY_VIOLATION"
    return f"envoi d'un evenement avec details.text -> HTTP {r.status_code} : " + ("REFUSE, PrivacyGuard OK" if ok else "ERREUR : non refuse !")


DIRECT = {
    "brute_force": brute_force, "spraying": spraying, "brute_then_success": brute_then_success, "replay": replay,
    "tag_tamper": tag_tamper, "phishing_campaign": phishing_campaign, "flood": flood, "silence": silence,
    "normal_traffic": normal_traffic, "privacy_violation": privacy_violation, "unauth_burst": unauth_burst,
    "spoof": spoof, "key_exchange_fail": key_exchange_fail, "ignored_warnings": ignored_warnings, "duplicate": duplicate,
}

# ---------------------------------------------------------------------- mode reel (vrais endpoints du backend)
PEM_FACTICE = ("-----BEGIN RSA PUBLIC KEY-----\nMIIBCgKCAQEAsimulateur0000000000000000000000000000000000000000000000\n"
               "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END RSA PUBLIC KEY-----\n")
PASSWORD = "Victime-motdepasse-123"


class RealBackend:
    def __init__(self, base_url="http://127.0.0.1:8000", client=None, sleep=time.sleep):
        self.base = base_url.rstrip("/")
        self.c = client or httpx.Client(timeout=10)
        self.sleep = sleep

    def register(self, username, password=PASSWORD):
        return self.c.post(f"{self.base}/auth/register",
                           json={"username": username, "password": password, "public_key_pem": PEM_FACTICE})

    def login(self, username, password):
        return self.c.post(f"{self.base}/auth/login", json={"username": username, "password": password})

    def wait_locked(self, username, password, tries=6):
        """Laisse au SOC le temps de detecter (R001) puis de verrouiller, avant de tester le bon mot de passe."""
        self.sleep(2)
        for _ in range(tries):
            r = self.login(username, password)
            if r.status_code == 403:
                return r
            self.sleep(1)
        return r


def real_brute_force(b, user="alice", **_):
    b.register(user)
    for _ in range(5):
        b.login(user, "mauvais-mot-de-passe")
    r = b.wait_locked(user, PASSWORD)
    return (f"5 mauvais mots de passe sur {user}, puis connexion avec le BON mot de passe -> HTTP {r.status_code} "
            + ("ACCOUNT_LOCKED : le SOC a verrouille le compte, preuve que la reponse marche" if r.status_code == 403
               else "(compte non verrouille : le SOC tourne-t-il ? backend en SOC_MODE=http ?)"))


def real_brute_then_success(b, user="alice", **_):
    b.register(user)
    for _ in range(5):
        b.login(user, "mauvais-mot-de-passe")
    r = b.login(user, PASSWORD)
    return f"5 echecs puis connexion avec le bon mot de passe -> HTTP {r.status_code} (R001 puis R003 critique attendues)"


def real_spraying(b, **_):
    for i in range(6):
        b.login(f"inconnu{i}{uuid.uuid4().hex[:4]}", "mauvais-mot-de-passe")
    return "6 noms d'utilisateur differents depuis la meme IP (R002 attendue)"


def real_unauth_burst(b, **_):
    for _ in range(6):
        b.c.post(f"{b.base}/messages", json={"x": 1})
    return "6 paquets sans jeton (R008 attendue)"


def _paquet(sender, receiver, conv, n):
    import base64, os
    return {"message_id": str(uuid.uuid4()), "conversation_id": conv, "sender_id": sender, "receiver_id": receiver,
            "mode": "CMAC", "key_id": "k_sim", "counter": n,
            "nonce_b64": base64.b64encode(os.urandom(16)).decode(), "ciphertext_b64": base64.b64encode(os.urandom(32)).decode(),
            "tag_b64": base64.b64encode(os.urandom(16)).decode(), "timestamp": iso(datetime.now(timezone.utc))}


def _deux_utilisateurs(b):
    suffixe = uuid.uuid4().hex[:6]
    res = []
    for nom in (f"sim_a_{suffixe}", f"sim_b_{suffixe}"):
        uid = b.register(nom).json()["user_id"]
        tok = b.login(nom, PASSWORD).json()["token"]
        res.append((nom, uid, {"Authorization": f"Bearer {tok}"}))
    return res


def real_flood(b, **_):
    (_, ua, ha), (_, ub, _) = _deux_utilisateurs(b)
    conv = "conv_" + "_".join(sorted([ua, ub]))
    codes = [b.c.post(f"{b.base}/messages", headers=ha, json=_paquet(ua, ub, conv, i + 1)).status_code for i in range(36)]
    return f"36 paquets en rafale par {ua} -> {codes.count(202)} acceptes, {codes.count(429)} refuses (429) (R009 attendue)"


def real_spoof(b, **_):
    (_, ua, ha), (_, ub, _) = _deux_utilisateurs(b)
    conv = "conv_" + "_".join(sorted([ua, ub]))
    r = b.c.post(f"{b.base}/messages", headers=ha, json=_paquet(ub, ua, conv, 1))     # A envoie au nom de B
    return f"{ua} envoie un paquet au nom de {ub} -> HTTP {r.status_code} (R013 attendue : {ua} sera verrouille, pas la victime {ub})"


def real_duplicate(b, **_):
    (_, ua, ha), (_, ub, _) = _deux_utilisateurs(b)
    conv = "conv_" + "_".join(sorted([ua, ub]))
    p = _paquet(ua, ub, conv, 1)
    r1 = b.c.post(f"{b.base}/messages", headers=ha, json=p)
    r2 = b.c.post(f"{b.base}/messages", headers=ha, json=p)
    return f"meme paquet envoye 2 fois par {ua} -> HTTP {r1.status_code} puis {r2.status_code} (R005 attendue : rotation forcee de {conv})"


REAL = {"duplicate": real_duplicate, "brute_force": real_brute_force, "brute_then_success": real_brute_then_success, "spraying": real_spraying,
        "unauth_burst": real_unauth_burst, "flood": real_flood, "spoof": real_spoof}


def main(argv=None):
    load_env()
    p = argparse.ArgumentParser(description="Simulateur d'attaques SecureTalk SOC")
    p.add_argument("scenario", choices=sorted(set(DIRECT) | set(REAL)))
    p.add_argument("--user", default="alice")
    p.add_argument("--user-id", default=None)
    p.add_argument("--ip", default="203.0.113.9")
    p.add_argument("--conversation", default="conv_u_1a_u_2b")
    p.add_argument("--sender", default="u_9z")
    p.add_argument("--victims", type=int, default=4)
    p.add_argument("--source", default="relay", choices=["auth", "relay", "phishing"])
    p.add_argument("--minutes", type=float, default=5)
    p.add_argument("--fast", action="store_true", help="normal_traffic sans attendre")
    p.add_argument("--real", action="store_true", help="appelle les vrais endpoints du backend")
    p.add_argument("--soc-url", default=os.environ.get("SOC_BASE_URL", "http://127.0.0.1:8002"))
    p.add_argument("--backend-url", default=os.environ.get("BACKEND_URL", "http://127.0.0.1:8000"))
    a = p.parse_args(argv)

    if a.real:
        if a.scenario not in REAL:
            sys.exit(f"Le mode --real n'existe que pour : {', '.join(sorted(REAL))}. Les autres : mode direct.")
        print(REAL[a.scenario](RealBackend(a.backend_url), user=a.user))
        return 0
    s = SocSender(a.soc_url)
    f = DIRECT[a.scenario]
    if a.scenario in ("brute_force", "brute_then_success"):
        msg = f(s, a.user, a.user_id, a.ip)
    elif a.scenario == "spraying":
        msg = f(s, a.ip)
    elif a.scenario in ("replay", "tag_tamper", "key_exchange_fail"):
        msg = f(s, a.conversation, a.user_id or "u_2b")
    elif a.scenario == "phishing_campaign":
        msg = f(s, a.sender, a.victims)
    elif a.scenario in ("flood", "ignored_warnings", "spoof", "duplicate"):
        msg = f(s, a.user_id or a.user)
    elif a.scenario == "silence":
        msg = f(s, a.source)
    elif a.scenario == "normal_traffic":
        msg = f(s, a.minutes, a.fast)
    else:
        msg = f(s)
    print(msg)
    print(f"{s.sent} evenement(s) envoye(s) ; codes HTTP : {sorted(set(s.statuses))}")
    if any(c in (401, 403) for c in s.statuses):
        print("ATTENTION : cle API refusee. Verifiez SOC_KEY_* dans .env (memes valeurs que le SOC).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
