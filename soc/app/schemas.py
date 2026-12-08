"""Contrat Event (guide 2.2) et liste officielle des types (2.3)."""
import uuid
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SOURCE_EVENT_TYPES = {
    "auth": {"REGISTER_SUCCESS", "LOGIN_SUCCESS", "LOGIN_FAIL", "LOGOUT", "SESSION_EXPIRED",
             "ACCOUNT_LOCKED", "ACCOUNT_UNLOCKED", "HEARTBEAT"},
    "relay": {"PACKET_ROUTED", "MESSAGE_DELIVERED", "PACKET_REJECTED_UNAUTH", "PACKET_REJECTED_DUPLICATE",
              "RATE_LIMIT_EXCEEDED", "HEARTBEAT"},
    "crypto": {"GCM_AUTH_FAIL", "CMAC_AUTH_FAIL", "REPLAY_DETECTED", "KEY_EXCHANGE_FAIL", "KEY_ROTATED"},
    "phishing": {"MESSAGE_SCANNED_SAFE", "SUSPICIOUS_MESSAGE", "PHISHING_DETECTED", "HEARTBEAT"},
    "client": {"MESSAGE_BLOCKED", "WARNING_SHOWN", "USER_OVERRODE_WARNING"},
}
DEFAULT_SEVERITY = {
    "REGISTER_SUCCESS": "info", "LOGIN_SUCCESS": "info", "LOGIN_FAIL": "low", "LOGOUT": "info",
    "SESSION_EXPIRED": "info", "ACCOUNT_LOCKED": "medium", "ACCOUNT_UNLOCKED": "info",
    "PACKET_ROUTED": "info", "MESSAGE_DELIVERED": "info", "PACKET_REJECTED_UNAUTH": "medium",
    "RATE_LIMIT_EXCEEDED": "medium", "HEARTBEAT": "info", "PACKET_REJECTED_DUPLICATE": "medium",
    "GCM_AUTH_FAIL": "high", "CMAC_AUTH_FAIL": "high",
    "REPLAY_DETECTED": "high", "KEY_EXCHANGE_FAIL": "high", "KEY_ROTATED": "info",
    "MESSAGE_SCANNED_SAFE": "info", "SUSPICIOUS_MESSAGE": "low", "PHISHING_DETECTED": "medium",
    "MESSAGE_BLOCKED": "medium", "WARNING_SHOWN": "low", "USER_OVERRODE_WARNING": "low",
    "PRIVACY_VIOLATION_BLOCKED": "medium",
}
SEVERITIES = ("info", "low", "medium", "high", "critical")


class ActorIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    user_id: Optional[str] = Field(default=None, max_length=100)
    username: Optional[str] = Field(default=None, max_length=256)
    ip: Optional[str] = Field(default=None, max_length=64)


class TargetIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    user_id: Optional[str] = Field(default=None, max_length=100)
    conversation_id: Optional[str] = Field(default=None, max_length=210)


class EventIn(BaseModel):
    model_config = ConfigDict(extra="ignore")
    event_id: str
    timestamp: str
    source: str
    event_type: str
    severity: Optional[str] = None
    actor: ActorIn
    target: Optional[TargetIn] = None
    details: Optional[dict] = None

    @field_validator("event_id")
    @classmethod
    def _uuid(cls, v):
        try:
            return str(uuid.UUID(v))
        except Exception:
            raise ValueError("event_id : UUID invalide") from None

    @field_validator("timestamp")
    @classmethod
    def _ts(cls, v):
        try:
            datetime.fromisoformat(v.replace("Z", "+00:00"))
        except Exception:
            raise ValueError("timestamp : date ISO 8601 invalide") from None
        return v

    @field_validator("source")
    @classmethod
    def _source(cls, v):
        if v not in SOURCE_EVENT_TYPES:
            raise ValueError("source inconnue")
        return v

    @field_validator("severity")
    @classmethod
    def _sev(cls, v):
        if v is not None and v not in SEVERITIES:
            raise ValueError("severity inconnue")
        return v

    @model_validator(mode="after")
    def _coherence(self):
        if self.event_type not in SOURCE_EVENT_TYPES[self.source]:
            raise ValueError("event_type inconnu ou incompatible avec la source")
        if self.event_type != "HEARTBEAT" and not any(
                (self.actor.user_id, self.actor.username, self.actor.ip)):
            raise ValueError("actor : user_id, username ou ip requis")
        return self
