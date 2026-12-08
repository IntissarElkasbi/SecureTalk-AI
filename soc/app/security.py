"""Securite du SOC lui-meme (guide 6.19) : compte analyste (mot de passe hache Argon2), session signee,
protection CSRF, limitation des essais de connexion. Le dashboard n'est JAMAIS ouvert a tout le monde."""
import base64
import hashlib
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Request

from app.errors import SocError

COOKIE = "soc_session"
SESSION_SECONDS = 8 * 3600


class AnalystSecurity:
    def __init__(self, settings):
        self.s = settings
        self.enabled = bool(settings.analyst_password)
        ph = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1) if settings.fast_hash else PasswordHasher()
        self.ph = ph
        self._hash = ph.hash(settings.analyst_password) if self.enabled else ph.hash(secrets.token_urlsafe(16))
        self._secret = (settings.secret_key or secrets.token_hex(32)).encode("utf-8")
        self._fails = defaultdict(deque)
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ mot de passe
    def verify(self, username: str, password: str) -> bool:
        try:
            ok = self.ph.verify(self._hash, password or "")
        except (VerificationError, InvalidHashError):
            ok = False
        return bool(ok and self.enabled and hmac.compare_digest((username or "").encode(), self.s.analyst_username.encode()))

    def attempt_allowed(self, ip: str, now: float = None) -> bool:
        now = now or time.monotonic()
        with self._lock:
            q = self._fails[ip]
            while q and now - q[0] > 60:
                q.popleft()
            return len(q) < 5

    def record_failure(self, ip: str, now: float = None) -> None:
        with self._lock:
            self._fails[ip].append(now or time.monotonic())

    # ------------------------------------------------------------------ cookie de session signe
    def _sign(self, payload: str) -> str:
        return hmac.new(self._secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def make_cookie(self, username: str) -> str:
        payload = f"{username}|{int(time.time()) + SESSION_SECONDS}"
        return base64.urlsafe_b64encode(f"{payload}|{self._sign(payload)}".encode()).decode()

    def read_cookie(self, valeur: Optional[str]) -> Optional[str]:
        try:
            username, exp, sig = base64.urlsafe_b64decode((valeur or "").encode()).decode().rsplit("|", 2)
            if not hmac.compare_digest(sig, self._sign(f"{username}|{exp}")) or int(exp) < time.time():
                return None
            return username if username == self.s.analyst_username else None
        except Exception:
            return None

    def csrf_token(self, cookie_value: str) -> str:
        return self._sign("csrf|" + cookie_value)[:32]

    def csrf_ok(self, cookie_value: Optional[str], token: Optional[str]) -> bool:
        return bool(cookie_value and token and hmac.compare_digest(self.csrf_token(cookie_value), token))

    # ------------------------------------------------------------------ authentification d'une requete
    def authenticate(self, request: Request, require_csrf_header: bool = True) -> str:
        """Retourne le nom de l'analyste (cookie de session, ou HTTP Basic pour les scripts/tests)."""
        if not self.enabled:
            raise SocError(503, "ANALYST_DISABLED", "SOC_ANALYST_PASSWORD n'est pas configure : acces analyste desactive")
        ip = request.client.host if request.client else "?"
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("basic "):
            if not self.attempt_allowed(ip):
                raise SocError(429, "TOO_MANY_ATTEMPTS", "Trop d'essais, reessayez dans une minute")
            try:
                user, _, pwd = base64.b64decode(auth[6:]).decode().partition(":")
            except Exception:
                raise SocError(401, "UNAUTHENTICATED", "Authentification requise") from None
            if self.verify(user, pwd):
                return user
            self.record_failure(ip)
            raise SocError(401, "UNAUTHENTICATED", "Authentification requise")
        valeur = request.cookies.get(COOKIE)
        user = self.read_cookie(valeur)
        if user is None:
            raise SocError(401, "UNAUTHENTICATED", "Authentification requise")
        if require_csrf_header and request.method not in ("GET", "HEAD", "OPTIONS"):
            if not self.csrf_ok(valeur, request.headers.get("x-csrf-token")):
                raise SocError(403, "CSRF", "Jeton CSRF manquant ou invalide")
        return user
