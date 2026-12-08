"""PrivacyGuard (guide 2.9 et 6.4) : le SOC ne doit JAMAIS recevoir de contenu ni de secret.

Refuse : un champ interdit (a n'importe quelle profondeur), un texte de plus de 200 caracteres,
une valeur qui ressemble a un secret (longue chaine Base64 de plus de 64 caracteres).
L'erreur ne contient que le CHEMIN du champ fautif, jamais sa valeur.
"""
import re

FORBIDDEN_KEYS = frozenset({
    "message", "text", "plaintext", "content", "body", "key", "session_key",
    "private_key", "password", "token", "ciphertext",
})
MAX_STRING = 200
_B64_LONG = re.compile(r"^[A-Za-z0-9+/=_\-]{65,}$")


class PrivacyViolation(ValueError):
    def __init__(self, path: str, reason: str):
        super().__init__(f"{reason} : {path}")
        self.path = path
        self.reason = reason


def check(obj, path: str = "event") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in FORBIDDEN_KEYS:
                raise PrivacyViolation(f"{path}.{k}", "champ interdit")
            check(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            check(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        if len(obj) > MAX_STRING:
            raise PrivacyViolation(path, "texte trop long (suspect)")
        if _B64_LONG.match(obj):
            raise PrivacyViolation(path, "valeur qui ressemble a un secret")
