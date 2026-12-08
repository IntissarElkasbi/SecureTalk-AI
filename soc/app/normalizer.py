"""EventNormalizer (guide 6.5) : tous les evenements dans le meme format, quelle que soit la source."""
import ipaddress
import json
from datetime import datetime, timedelta, timezone

from app.schemas import DEFAULT_SEVERITY, EventIn

MAX_FUTURE = timedelta(minutes=5)
MAX_PAST = timedelta(hours=24)
MAX_STR = 128
MAX_DETAILS_JSON = 2048


def _utc_naive(texte: str) -> datetime:
    dt = datetime.fromisoformat(texte.replace("Z", "+00:00"))
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _cut(v, n=MAX_STR):
    return v[:n] if isinstance(v, str) else v


def _clean_details(details):
    details = details or {}
    if len(json.dumps(details, ensure_ascii=False, default=str)) > MAX_DETAILS_JSON:
        return {"truncated": True}
    return {str(k)[:48]: (_cut(v) if isinstance(v, str) else v) for k, v in details.items()}


def to_common_schema(raw: EventIn, now: datetime) -> dict:
    """Retourne un dictionnaire propre. Les dates fausses sont MARQUEES (clock_skew), pas perdues :
    pour les fenetres de detection on utilise alors l'heure de reception."""
    ts = _utc_naive(raw.timestamp)
    skew = ts > now + MAX_FUTURE or ts < now - MAX_PAST
    ip, details = raw.actor.ip, _clean_details(raw.details)
    if ip is not None:
        try:
            ip = str(ipaddress.ip_address(ip.strip()))
        except ValueError:
            ip = None
            details["ip_invalid"] = True
    username = raw.actor.username.strip().lower()[:64] if raw.actor.username else None
    target = raw.target
    return {
        "event_id": raw.event_id,
        "timestamp": ts,
        "received_at": now,
        "effective_at": now if skew else ts,
        "clock_skew": skew,
        "source": raw.source,
        "event_type": raw.event_type,
        "severity": raw.severity or DEFAULT_SEVERITY.get(raw.event_type, "info"),
        "actor_user_id": _cut(raw.actor.user_id),
        "actor_username": username or None,
        "actor_ip": ip,
        "target_user_id": _cut(target.user_id) if target else None,
        "target_conversation_id": _cut(target.conversation_id, 210) if target else None,
        "details": details,
    }
