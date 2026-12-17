"""
A3 — Réutilisation de nonce AES-GCM (vulnérable : lignes 31, 108, 126, combinées à 80-81).

Le nonce est la constante b"\\x00"*12 et la clé ne dépend que de la seconde courante :
deux messages envoyés dans la même seconde utilisent la même paire (clé, nonce), donc
le même flux de clé CTR. Alors C1 xor C2 = P1 xor P2.
Exploitation complète (bonus) : connaissant un message P1 (ex. un message type ou
une notification automatique), l'attaquant retrouve le message inconnu P2.
"""

import time

import commun


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def attendre_debut_de_seconde():
    while time.time() % 1 > 0.05:
        time.sleep(0.005)


def attaque(mod) -> bool:
    commun.creer(mod, "alice", "bob")
    connu = "Message automatique : votre colis est disponible au point relais n 18."
    inconnu = "Le mot de passe du wifi est Tournesol#2026"

    attendre_debut_de_seconde()
    m1 = commun.envoyer(mod, "alice", "bob", connu)
    m2 = commun.envoyer(mod, "alice", "bob", inconnu)
    print("Dates des deux messages :", commun.date_du_message(m1), commun.date_du_message(m2))

    c1 = mod.unb64(m1["chiffre"])[:-16]   # on retire le tag GCM (16 octets)
    c2 = mod.unb64(m2["chiffre"])[:-16]
    flux = xor(c1, connu.encode())          # flux de clé = C1 xor P1
    retrouve = xor(c2, flux)
    print("Texte reconstruit par l'attaquant :", retrouve)
    if commun.est_corrige(mod):
        n1, n2 = mod.unb64(m1["nonce"]), mod.unb64(m2["nonce"])
        print("Nonces :", n1.hex(), "/", n2.hex(), "-> distincts :", n1 != n2)
    return retrouve == inconnu.encode()


if __name__ == "__main__":
    commun.lancer("A3 - Réutilisation de nonce AES-GCM (C1 xor C2 = P1 xor P2)", attaque)
