"""
A1 — Clé de session prévisible (vulnérable : lignes 18, 78-81).

La clé AES est tirée avec le module `random` (Mersenne Twister, non cryptographique)
initialisé par random.seed(int(time.time())). L'horodatage est même écrit en clair dans
le message (champ "date"). L'attaquant essaie toutes les graines autour de cette date,
régénère la clé candidate et la valide grâce au tag GCM : il lit le message SANS aucune clé privée.
"""

import random

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import commun

FENETRE = 120   # secondes testées de part et d'autre de la date affichée


def attaque(mod) -> bool:
    commun.creer(mod, "alice", "bob")
    secret = "Code d'acces au batiment : 4417-B"
    msg = commun.envoyer(mod, "alice", "bob", secret)
    print("Message intercepté (date en clair) :", commun.date_du_message(msg))

    chiffre = mod.unb64(msg["chiffre"])
    nonce, aad = commun.nonce_et_aad(mod, msg)
    date = commun.date_du_message(msg)

    for graine in range(date - FENETRE, date + FENETRE + 1):
        random.seed(graine)
        cle = bytes(random.getrandbits(8) for _ in range(16))
        try:
            clair = AESGCM(cle).decrypt(nonce, chiffre, aad).decode()
        except InvalidTag:
            continue
        print(f"Graine trouvée : {graine} -> clé {cle.hex()}")
        print("Message déchiffré par l'attaquant :", clair)
        return clair == secret
    print(f"Aucune des {2 * FENETRE + 1} graines ne donne la clé : la clé ne dépend plus de l'heure.")
    return False


if __name__ == "__main__":
    commun.lancer("A1 - Clé de session prévisible (random + time)", attaque)
