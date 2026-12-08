r"""Cree une petite autorite de certification LOCALE et un certificat serveur pour 127.0.0.1 / localhost.

    python tools\make_certs.py            (cree certs\ca.pem, certs\server.pem, certs\server.key)
    python tools\make_certs.py --force    (recree tout)

- Cles ECDSA P-256 (rapides, sures, acceptees par TLS 1.3).
- La cle privee de l'autorite n'est JAMAIS ecrite sur le disque : elle sert a signer puis elle est oubliee.
- Le dossier certs\ est dans .gitignore : ne jamais envoyer server.key sur GitHub.
- Les clients font confiance a certs\ca.pem (variable SECURETALK_CA / SSL_CERT_FILE), jamais verify=False.
Necessite le module `cryptography` (python -m pip install cryptography).
"""
import datetime
import ipaddress
import os
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CERTS = Path(__file__).resolve().parent.parent / "certs"


def _nom(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureTalk AI (local)"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def creer():
    maintenant = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(_nom("SecureTalk Local CA")).issuer_name(_nom("SecureTalk Local CA"))
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(maintenant).not_valid_after(maintenant + datetime.timedelta(days=825))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                                       encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv = (x509.CertificateBuilder().subject_name(_nom("localhost")).issuer_name(ca.subject)
           .public_key(srv_key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(maintenant).not_valid_after(maintenant + datetime.timedelta(days=397))
           .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                       x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                                                       x509.IPAddress(ipaddress.ip_address("::1"))]), critical=False)
           .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
           .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=False, crl_sign=False, content_commitment=False,
                                        key_encipherment=False, data_encipherment=False, key_agreement=False,
                                        encipher_only=False, decipher_only=False), critical=True)
           .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
           .sign(ca_key, hashes.SHA256()))
    return ca, srv, srv_key


def main():
    force = "--force" in sys.argv
    if (CERTS / "ca.pem").exists() and (CERTS / "server.key").exists() and not force:
        print(f"Certificats deja presents dans {CERTS} (utilisez --force pour les recreer).")
        return 0
    CERTS.mkdir(exist_ok=True)
    ca, srv, srv_key = creer()
    pem = serialization.Encoding.PEM
    (CERTS / "ca.pem").write_bytes(ca.public_bytes(pem))
    (CERTS / "server.pem").write_bytes(srv.public_bytes(pem))
    cle = CERTS / "server.key"
    cle.write_bytes(srv_key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    try:
        os.chmod(cle, 0o600)
    except OSError:
        pass
    print(f"Certificats crees dans {CERTS}")
    print("  ca.pem      : autorite locale (les clients lui font confiance)")
    print("  server.pem  : certificat du serveur (localhost, 127.0.0.1, ::1), valable 397 jours")
    print("  server.key  : cle privee du serveur (SECRETE : jamais sur GitHub)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
