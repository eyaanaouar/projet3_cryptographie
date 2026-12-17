"""
QuickChat — messagerie chiffrée « maison » (version 0.3, écrite à la hâte)

Fonctionnement prévu :
  - chaque utilisateur a une paire RSA (créée par creer_utilisateur) ;
  - un message est chiffré avec une clé de session AES ;
  - la clé de session est chiffrée pour le destinataire avec sa clé publique RSA ;
  - les pièces jointes sont chiffrées avec une clé AES de l'application ;
  - une empreinte permet de vérifier que le message n'a pas été modifié.

ATTENTION : ce code contient volontairement des erreurs cryptographiques.
Il sert de support au sujet 3 du projet (audit). Ne l'utilisez pas pour protéger de vraies données.
"""

import base64
import hashlib
import json
import random
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DOSSIER_CLES = Path("cles")
DOSSIER_MESSAGES = Path("messages")

# Nonce utilisé pour AES-GCM (12 octets, comme demandé par la norme)
NONCE = b"\x00" * 12


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


# ------------------------------------------------------------------
# Gestion des utilisateurs
# ------------------------------------------------------------------

def creer_utilisateur(nom: str) -> None:
    """Crée la paire RSA d'un utilisateur et l'enregistre sur le disque."""
    DOSSIER_CLES.mkdir(exist_ok=True)
    cle_privee = rsa.generate_private_key(public_exponent=3, key_size=2048)

    pem_prive = cle_privee.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pem_public = cle_privee.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    (DOSSIER_CLES / f"{nom}_prive.pem").write_bytes(pem_prive)
    (DOSSIER_CLES / f"{nom}_public.pem").write_bytes(pem_public)


def charger_cle_privee(nom: str):
    pem = (DOSSIER_CLES / f"{nom}_prive.pem").read_bytes()
    return serialization.load_pem_private_key(pem, password=None)


def charger_cle_publique(nom: str):
    pem = (DOSSIER_CLES / f"{nom}_public.pem").read_bytes()
    return serialization.load_pem_public_key(pem)


# ------------------------------------------------------------------
# Clé de session
# ------------------------------------------------------------------

def nouvelle_cle_session() -> bytes:
    """Génère une clé AES de 128 bits pour un message."""
    random.seed(int(time.time()))
    return bytes(random.getrandbits(8) for _ in range(16))


def chiffrer_cle_session(cle: bytes, destinataire: str) -> int:
    """Chiffre la clé de session pour le destinataire : c = m^e mod n."""
    pub = charger_cle_publique(destinataire).public_numbers()
    m = int.from_bytes(cle, "big")
    return pow(m, pub.e, pub.n)


def dechiffrer_cle_session(c: int, destinataire: str) -> bytes:
    priv = charger_cle_privee(destinataire).private_numbers()
    m = pow(c, priv.d, priv.public_numbers.n)
    return m.to_bytes(16, "big")


# ------------------------------------------------------------------
# Messages
# ------------------------------------------------------------------

def empreinte(expediteur: str, destinataire: str, texte: bytes) -> str:
    """Empreinte d'intégrité du message."""
    return hashlib.sha256(expediteur.encode() + destinataire.encode() + texte).hexdigest()


def envoyer(expediteur: str, destinataire: str, texte: str) -> dict:
    cle = nouvelle_cle_session()
    chiffre = AESGCM(cle).encrypt(NONCE, texte.encode("utf-8"), None)

    message = {
        "de": expediteur,
        "a": destinataire,
        "date": int(time.time()),
        "cle_chiffree": str(chiffrer_cle_session(cle, destinataire)),
        "chiffre": b64(chiffre),
        "empreinte": empreinte(expediteur, destinataire, texte.encode("utf-8")),
    }
    DOSSIER_MESSAGES.mkdir(exist_ok=True)
    chemin = DOSSIER_MESSAGES / f"{expediteur}_{destinataire}_{message['date']}.json"
    chemin.write_text(json.dumps(message, indent=2), encoding="utf-8")
    return message


def recevoir(message: dict, destinataire: str) -> str:
    cle = dechiffrer_cle_session(int(message["cle_chiffree"]), destinataire)
    texte = AESGCM(cle).decrypt(NONCE, unb64(message["chiffre"]), None)

    if empreinte(message["de"], message["a"], texte) != message["empreinte"]:
        print("[!] Empreinte incorrecte, le message a peut-être été modifié.")
    return texte.decode("utf-8")


# ------------------------------------------------------------------
# Pièces jointes
# ------------------------------------------------------------------

# Clé de l'application pour les pièces jointes
CLE_PIECES_JOINTES = b"QuickChat2026!!!"


def _completer(data: bytes) -> bytes:
    n = 16 - len(data) % 16
    return data + bytes([n]) * n


def _retirer(data: bytes) -> bytes:
    return data[: -data[-1]]


def chiffrer_piece_jointe(contenu: bytes) -> bytes:
    enc = Cipher(algorithms.AES(CLE_PIECES_JOINTES), modes.ECB()).encryptor()
    return enc.update(_completer(contenu)) + enc.finalize()


def dechiffrer_piece_jointe(chiffre: bytes) -> bytes:
    dec = Cipher(algorithms.AES(CLE_PIECES_JOINTES), modes.ECB()).decryptor()
    return _retirer(dec.update(chiffre) + dec.finalize())


# ------------------------------------------------------------------
# Démonstration
# ------------------------------------------------------------------

if __name__ == "__main__":
    for u in ("alice", "bob"):
        creer_utilisateur(u)

    m = envoyer("alice", "bob", "Rendez-vous demain a 10 h devant la salle B12.")
    print("Message envoyé :", json.dumps(m, indent=2)[:300], "...")
    print("Bob lit :", recevoir(m, "bob"))

    pj = chiffrer_piece_jointe(b"Releve de notes - confidentiel")
    print("Pièce jointe chiffrée :", pj.hex())
    print("Pièce jointe déchiffrée :", dechiffrer_piece_jointe(pj))
