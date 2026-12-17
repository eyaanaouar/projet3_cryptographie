"""
A7 — L'« empreinte » révèle le message (vulnérable : lignes 101-103, 116).

empreinte = SHA-256(de || a || texte) est publiée EN CLAIR à côté du chiffré.
Un hachage n'est pas un chiffrement : pour un message court ou prévisible
(oui/non, montant, code PIN, heure...), l'attaquant hache chaque candidat et compare.
"""

import hashlib

import commun


def attaque(mod) -> bool:
    commun.creer(mod, "alice", "bob")
    reponse = "Code PIN de la carte : 0427"
    msg = commun.envoyer(mod, "alice", "bob", reponse)

    if "empreinte" not in msg:
        print("Le message ne contient plus d'empreinte en clair du texte.")
        return False

    essais = 0
    for pin in range(10000):
        candidat = f"Code PIN de la carte : {pin:04d}"
        essais += 1
        if hashlib.sha256(b"alice" + b"bob" + candidat.encode()).hexdigest() == msg["empreinte"]:
            print(f"Texte retrouvé en {essais} hachages : {candidat!r}")
            return candidat == reponse
    return False


if __name__ == "__main__":
    commun.lancer("A7 - Empreinte SHA-256 en clair : attaque par dictionnaire", attaque)
