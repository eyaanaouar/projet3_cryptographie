"""
A6 — Clés privées stockées en clair (vulnérable : lignes 51-55, 64-66).

Les fichiers cles/*_prive.pem sont écrits avec NoEncryption() : toute personne qui lit le
disque (sauvegarde, poste partagé, dépôt Git oublié, malware) récupère la clé privée et
déchiffre tous les messages passés et futurs du propriétaire.
"""

from cryptography.hazmat.primitives import serialization

import commun
from pathlib import Path


def attaque(mod) -> bool:
    commun.creer(mod, "alice", "bob")
    commun.envoyer(mod, "alice", "bob", "Message confidentiel pour Bob")

    volees = 0
    for f in sorted(Path("cles").glob("*prive.pem")):
        entete = f.read_bytes().splitlines()[0].decode()
        try:
            serialization.load_pem_private_key(f.read_bytes(), password=None)
            print(f"{f.name:32s} {entete} -> chargée SANS mot de passe")
            volees += 1
        except (TypeError, ValueError):
            print(f"{f.name:32s} {entete} -> protégée par mot de passe")
    return volees > 0


if __name__ == "__main__":
    commun.lancer("A6 - Clés privées non protégées", attaque)
