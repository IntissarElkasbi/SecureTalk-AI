"""EventCollector (guide 6.4) : porte d'entree unique du SOC. Ordre des controles (arret au premier echec) :

  1. cle API presente et valide (comparaison en temps constant)         -> 401
  2. taille du corps (max 16 Ko)                                        -> 413
  3. version du contrat (si l'en-tete X-Contract-Version est present)   -> 400
  4. JSON valide, puis correspondance source <-> cle                    -> 400 / 403
  5. format Pydantic (types, enumerations, UUID, date)                  -> 400
  6. PrivacyGuard (champs interdits, textes longs, secrets)             -> 400 PRIVACY_VIOLATION
  7. anti-doublon : event_id deja connu                                 -> 202 sans reinserer
  8. debit par source (200 evenements/s)                                -> 429
  9. EventNormalizer -> stockage -> DetectionEngine
"""
import hmac
import json
import threading
import time
import uuid
from collections import defaultdict, deque

from pydantic import ValidationError
from sqlalchemy import select

from app import privacy_guard
from app.config import CONTRACT_VERSION
from app.db import audit, hash_key
from app.errors import SocError
from app.models import ApiKey, Event
from app.normalizer import to_common_schema
from app.schemas import EventIn


class EventCollector:
    def __init__(self, settings, engine):
        self.s, self.engine = settings, engine
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()
        self._last_audit = {}                              # limite le journal des cles invalides (anti-inondation)

    # ------------------------------------------------------------------ 1. cle API
    def check_api_key(self, db, cle: str, ip: str):
        """Retourne la source associee a la cle, ou leve 401. Comparaison en temps constant."""
        if cle:
            h = hash_key(cle)
            trouvee = None
            for row in db.scalars(select(ApiKey).where(ApiKey.active.is_(True))):
                if hmac.compare_digest(h, row.key_hash):
                    trouvee = row.source                    # pas de 'break' : temps constant
            if trouvee:
                return trouvee
        maintenant = time.monotonic()
        if maintenant - self._last_audit.get(ip, -999) > 10:     # une cle invalide est elle-meme un signal
            self._last_audit[ip] = maintenant
            audit(db, "system", "invalid_api_key", f"ip:{ip}", {"key_present": bool(cle)}, self.s.clock())
        raise SocError(401, "INVALID_API_KEY", "Cle API absente ou invalide")

    def _rate_ok(self, source: str) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[source]
            while q and now - q[0] > 1.0:
                q.popleft()
            if len(q) >= self.s.events_per_second:
                return False
            q.append(now)
            return True

    # ------------------------------------------------------------------ pipeline complet
    def receive(self, db, api_key: str, raw: bytes, ip: str, contract_version=None) -> dict:
        source_cle = self.check_api_key(db, api_key, ip)
        if len(raw) > self.s.max_body_bytes:
            raise SocError(413, "PAYLOAD_TOO_LARGE", f"Corps trop grand (maximum {self.s.max_body_bytes} octets)")
        if contract_version is not None and contract_version.strip() != CONTRACT_VERSION:
            raise SocError(400, "CONTRACT_VERSION_MISMATCH",
                           f"Version du contrat {contract_version!r} : ce SOC attend {CONTRACT_VERSION}")
        try:
            brut = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise SocError(400, "INVALID_FORMAT", "Corps JSON invalide") from None
        if not isinstance(brut, dict):
            raise SocError(400, "INVALID_FORMAT", "Un objet JSON est attendu")
        if isinstance(brut.get("source"), str) and brut["source"] != source_cle:
            raise SocError(403, "SOURCE_KEY_MISMATCH", "Cette cle API n'est pas celle de la source declaree")
        try:
            evt = EventIn.model_validate(brut)
        except ValidationError as err:
            champs = sorted({".".join(str(p) for p in e["loc"]) or "evenement" for e in err.errors()})
            raise SocError(400, "INVALID_FORMAT", "Evenement invalide : " + ", ".join(champs)) from None
        try:
            privacy_guard.check(brut)
        except privacy_guard.PrivacyViolation as err:
            self._internal_privacy_event(db, source_cle, err, ip)
            raise SocError(400, "PRIVACY_VIOLATION", f"Donnee interdite refusee ({err.reason}) : {err.path}") from None
        if db.get(Event, evt.event_id) is not None:
            return {"event_id": evt.event_id, "duplicate": True}
        if not self._rate_ok(source_cle):
            raise SocError(429, "RATE_LIMIT", "Trop d'evenements pour cette source")
        return self.ingest(db, evt)

    def ingest(self, db, evt: EventIn) -> dict:
        """Normalise, stocke, evalue les regles. (Utilise aussi directement par les tests de performance.)"""
        ev = to_common_schema(evt, self.s.clock())
        db.add(Event(**{k: v for k, v in ev.items() if k != "details"},
                     details_json=json.dumps(ev["details"], ensure_ascii=False)))
        db.commit()
        self.engine.evaluate(db, ev)
        return {"event_id": ev["event_id"], "duplicate": False}

    def _internal_privacy_event(self, db, source, err, ip):
        """L'equipe doit corriger l'emetteur : on garde une trace (le CHEMIN du champ, jamais sa valeur)."""
        now = self.s.clock()
        db.add(Event(event_id=str(uuid.uuid4()), timestamp=now, received_at=now, effective_at=now, clock_skew=False,
                     source="soc", event_type="PRIVACY_VIOLATION_BLOCKED", severity="medium", actor_ip=None,
                     actor_username=None, actor_user_id=None, target_user_id=None, target_conversation_id=None,
                     details_json=json.dumps({"offending_source": source, "field_path": err.path[:200],
                                              "reason": err.reason, "client_ip": ip})))
        db.commit()
