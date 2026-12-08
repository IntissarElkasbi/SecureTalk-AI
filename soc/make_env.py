"""Cree (ou complete) le fichier .env a la racine du depot, en UTF-8 SANS BOM.

    py soc\\make_env.py

- ne remplace JAMAIS une valeur deja renseignee ;
- remplit les valeurs vides avec des secrets aleatoires ;
- affiche le mot de passe de l'analyste (a noter, il sert a se connecter au dashboard).
"""
import secrets
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
FICHIER = RACINE / ".env"
CLES = ["SOC_KEY_AUTH", "SOC_KEY_RELAY", "SOC_KEY_CRYPTO", "SOC_KEY_PHISHING", "SOC_KEY_CLIENT",
        "INTERNAL_KEY_SOC_TO_BACKEND", "SOC_ANALYST_PASSWORD"]
FIXES = {"SOC_MODE": "http", "SOC_ANALYST_USER": "analyst", "BACKEND_URL": "http://127.0.0.1:8000",
         "ALLOWED_MODES": "CMAC"}   # le backend refuse AES-GCM : le projet utilise AES-CBC + CMAC (cours)


def lire(chemin: Path) -> dict:
    if not chemin.is_file():
        return {}
    brut = chemin.read_bytes()
    texte = brut.decode("utf-16") if brut.startswith((b"\xff\xfe", b"\xfe\xff")) else brut.decode("utf-8-sig")
    valeurs = {}
    for ligne in texte.splitlines():
        ligne = ligne.strip()
        if ligne and not ligne.startswith("#") and "=" in ligne:
            k, v = ligne.split("=", 1)
            valeurs[k.strip()] = v.strip()
    return valeurs


def main() -> int:
    actuel = lire(FICHIER)
    nouveau = dict(actuel)
    ajoutes = []
    for cle in CLES:
        if not nouveau.get(cle):
            nouveau[cle] = secrets.token_urlsafe(24)
            ajoutes.append(cle)
    for cle, valeur in FIXES.items():
        if cle not in nouveau:
            nouveau[cle] = valeur
            ajoutes.append(cle)
    ordre = CLES + list(FIXES) + [k for k in nouveau if k not in CLES and k not in FIXES]
    FICHIER.write_text("# Secrets de SecureTalk : ne JAMAIS envoyer ce fichier sur GitHub (il est dans .gitignore)\n"
                       + "".join(f"{k}={nouveau[k]}\n" for k in ordre), encoding="utf-8", newline="\n")
    print(f"Fichier {FICHIER} {'complete' if actuel else 'cree'} (UTF-8 sans BOM).")
    print("Valeurs ajoutees :", ", ".join(ajoutes) if ajoutes else "aucune (tout etait deja renseigne)")
    print(f"Connexion au dashboard : utilisateur = {nouveau.get('SOC_ANALYST_USER')}  mot de passe = {nouveau['SOC_ANALYST_PASSWORD']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
