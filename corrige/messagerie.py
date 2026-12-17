"""
QuickChat — version corrigée (sujet 3, audit).

Schéma retenu (chiffrement hybride + signature) :
  - chaque utilisateur possède DEUX paires RSA-3072 (e = 65537) :
      * une pour le chiffrement (RSA-OAEP, SHA-256, MGF1-SHA-256),
      * une pour la signature (RSA-PSS, SHA-256, MGF1-SHA-256, sel MAX_LENGTH) ;
    les clés privées sont stockées chiffrées par mot de passe (BestAvailableEncryption) ;
  - chaque message / pièce jointe est chiffré avec une clé AES-GCM fraîche de 256 bits
    (AESGCM.generate_key) et un nonce aléatoire de 12 octets (os.urandom) ;
  - l'en-tête (version, type, expéditeur, destinataire, date, identifiant) est lisible
    mais authentifié comme AAD ;
  - la clé AES est chiffrée pour le destinataire avec RSA-OAEP ;
  - l'expéditeur signe avec RSA-PSS la représentation déterministe
    json.dumps(..., sort_keys=True) de l'en-tête, du nonce, de la clé chiffrée et du chiffré ;
  - le destinataire vérifie la signature AVANT de déchiffrer, puis refuse les rejeux.

Toute anomalie lève MessageRejete : un message douteux n'est jamais renvoyé à l'utilisateur.
"""

import base64
import json
import os
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VERSION_CORRIGEE = True
VERSION_FORMAT = 1

DOSSIER_CLES = Path("cles")
DOSSIER_MESSAGES = Path("messages")

TAILLE_RSA = 3072            # >= 2048 exigé ; 3072 ≈ 128 bits de sécurité (NIST SP 800-57)
EXPOSANT_PUBLIC = 65537      # exposant standard (et non 3)
TAILLE_CLE_AES = 256         # bits
TAILLE_NONCE = 12            # octets, recommandé pour GCM

OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)
PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


class MessageRejete(Exception):
    """Levée dès qu'un message ne passe pas une vérification de sécurité."""


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def canonique(donnees: dict) -> bytes:
    """Représentation déterministe (cadre commun du projet)."""
    return json.dumps(donnees, sort_keys=True).encode("utf-8")


# ------------------------------------------------------------------
# Gestion des utilisateurs et des clés
# ------------------------------------------------------------------

def _chemin(nom: str, usage: str, visibilite: str) -> Path:
    return DOSSIER_CLES / f"{nom}_{usage}_{visibilite}.pem"


def creer_utilisateur(nom: str, mot_de_passe: bytes) -> None:
    """Crée une paire RSA de chiffrement et une paire RSA de signature, distinctes."""
    if not mot_de_passe:
        raise ValueError("un mot de passe est obligatoire pour protéger les clés privées")
    DOSSIER_CLES.mkdir(exist_ok=True)
    for usage in ("chiffrement", "signature"):
        cle_privee = rsa.generate_private_key(public_exponent=EXPOSANT_PUBLIC, key_size=TAILLE_RSA)
        pem_prive = cle_privee.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(mot_de_passe),
        )
        pem_public = cle_privee.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        _chemin(nom, usage, "prive").write_bytes(pem_prive)
        _chemin(nom, usage, "public").write_bytes(pem_public)


def charger_cle_privee(nom: str, usage: str, mot_de_passe: bytes):
    pem = _chemin(nom, usage, "prive").read_bytes()
    return serialization.load_pem_private_key(pem, password=mot_de_passe)


def charger_cle_publique(nom: str, usage: str):
    pem = _chemin(nom, usage, "public").read_bytes()
    return serialization.load_pem_public_key(pem)


# ------------------------------------------------------------------
# Clé de session
# ------------------------------------------------------------------

def nouvelle_cle_session() -> bytes:
    """Clé AES-256 issue du générateur cryptographique du système (os.urandom)."""
    return AESGCM.generate_key(bit_length=TAILLE_CLE_AES)


def chiffrer_cle_session(cle: bytes, destinataire: str) -> bytes:
    """RSA-OAEP : chiffrement probabiliste et rembourré de la clé AES."""
    return charger_cle_publique(destinataire, "chiffrement").encrypt(cle, OAEP)


def dechiffrer_cle_session(cle_chiffree: bytes, destinataire: str, mot_de_passe: bytes) -> bytes:
    priv = charger_cle_privee(destinataire, "chiffrement", mot_de_passe)
    return priv.decrypt(cle_chiffree, OAEP)


# ------------------------------------------------------------------
# Scellement générique (messages et pièces jointes)
# ------------------------------------------------------------------

def _corps(message: dict) -> dict:
    """Champs couverts par la signature (tout sauf la signature elle-même)."""
    return {k: message[k] for k in ("entete", "nonce", "cle_chiffree", "chiffre")}


def _sceller(type_: str, expediteur: str, destinataire: str, donnees: bytes,
             mot_de_passe_expediteur: bytes, extra: dict | None = None) -> dict:
    entete = {
        "version": VERSION_FORMAT,
        "type": type_,
        "de": expediteur,
        "a": destinataire,
        "date": int(time.time()),
        "id": os.urandom(16).hex(),        # identifiant unique : anti-rejeu
    }
    if extra:
        entete.update(extra)

    cle = nouvelle_cle_session()
    nonce = os.urandom(TAILLE_NONCE)        # nonce aléatoire, jamais réutilisé avec cette clé
    chiffre = AESGCM(cle).encrypt(nonce, donnees, canonique(entete))   # en-tête = AAD

    message = {
        "entete": entete,
        "nonce": b64(nonce),
        "cle_chiffree": b64(chiffrer_cle_session(cle, destinataire)),
        "chiffre": b64(chiffre),
    }
    cle_signature = charger_cle_privee(expediteur, "signature", mot_de_passe_expediteur)
    message["signature"] = b64(cle_signature.sign(canonique(_corps(message)), PSS, hashes.SHA256()))
    return message


def _registre_recus(destinataire: str) -> Path:
    return DOSSIER_MESSAGES / f".recus_{destinataire}.json"


def _ouvrir(message: dict, destinataire: str, mot_de_passe: bytes, type_attendu: str) -> bytes:
    try:
        entete = message["entete"]
        if entete.get("version") != VERSION_FORMAT or entete.get("type") != type_attendu:
            raise MessageRejete("format ou type de message inattendu")
        if entete.get("a") != destinataire:
            raise MessageRejete("ce message n'est pas adressé à ce destinataire")

        # 1) Authenticité de l'expéditeur : signature vérifiée AVANT tout déchiffrement
        cle_pub_exp = charger_cle_publique(entete["de"], "signature")
        cle_pub_exp.verify(unb64(message["signature"]), canonique(_corps(message)),
                           PSS, hashes.SHA256())

        # 2) Anti-rejeu : un identifiant déjà accepté est refusé
        registre = _registre_recus(destinataire)
        deja_vus = set(json.loads(registre.read_text())) if registre.exists() else set()
        if entete["id"] in deja_vus:
            raise MessageRejete("rejeu détecté : message déjà reçu")

        # 3) Déchiffrement de la clé de session puis du contenu, en-tête en AAD
        nonce = unb64(message["nonce"])
        if len(nonce) != TAILLE_NONCE:
            raise MessageRejete("nonce de taille invalide")
        cle = dechiffrer_cle_session(unb64(message["cle_chiffree"]), destinataire, mot_de_passe)
        clair = AESGCM(cle).decrypt(nonce, unb64(message["chiffre"]), canonique(entete))
    except MessageRejete:
        raise
    except (InvalidSignature, InvalidTag, ValueError, KeyError, TypeError, FileNotFoundError) as e:
        raise MessageRejete(f"message refusé ({type(e).__name__})") from None

    DOSSIER_MESSAGES.mkdir(exist_ok=True)
    deja_vus.add(entete["id"])
    registre.write_text(json.dumps(sorted(deja_vus)))
    return clair


# ------------------------------------------------------------------
# Messages
# ------------------------------------------------------------------

def envoyer(expediteur: str, destinataire: str, texte: str, mot_de_passe_expediteur: bytes) -> dict:
    message = _sceller("message", expediteur, destinataire, texte.encode("utf-8"),
                       mot_de_passe_expediteur)
    DOSSIER_MESSAGES.mkdir(exist_ok=True)
    chemin = DOSSIER_MESSAGES / f"{message['entete']['id']}.json"   # plus d'écrasement
    chemin.write_text(json.dumps(message, indent=2), encoding="utf-8")
    return message


def recevoir(message: dict, destinataire: str, mot_de_passe: bytes) -> str:
    return _ouvrir(message, destinataire, mot_de_passe, "message").decode("utf-8")


# ------------------------------------------------------------------
# Pièces jointes : même schéma que les messages (plus de clé fixe ni d'ECB)
# ------------------------------------------------------------------

def chiffrer_piece_jointe(contenu: bytes, expediteur: str, destinataire: str,
                          mot_de_passe_expediteur: bytes, nom_fichier: str = "piece_jointe") -> dict:
    return _sceller("piece_jointe", expediteur, destinataire, contenu,
                    mot_de_passe_expediteur, {"nom_fichier": nom_fichier})


def dechiffrer_piece_jointe(piece: dict, destinataire: str, mot_de_passe: bytes) -> bytes:
    return _ouvrir(piece, destinataire, mot_de_passe, "piece_jointe")


# ------------------------------------------------------------------
# Démonstration (mots de passe de démonstration uniquement)
# ------------------------------------------------------------------

if __name__ == "__main__":
    MDP = {"alice": b"demo-alice", "bob": b"demo-bob"}
    for u in MDP:
        creer_utilisateur(u, MDP[u])

    m = envoyer("alice", "bob", "Rendez-vous demain a 10 h devant la salle B12.", MDP["alice"])
    print("Message envoyé :", json.dumps(m, indent=2)[:300], "...")
    print("Bob lit :", recevoir(m, "bob", MDP["bob"]))
    try:
        recevoir(m, "bob", MDP["bob"])
    except MessageRejete as e:
        print("Second envoi du même message :", e)

    pj = chiffrer_piece_jointe(b"Releve de notes - confidentiel", "alice", "bob", MDP["alice"],
                               "releve.txt")
    print("Pièce jointe chiffrée :", pj["chiffre"][:40], "...")
    print("Pièce jointe déchiffrée :", dechiffrer_piece_jointe(pj, "bob", MDP["bob"]))
