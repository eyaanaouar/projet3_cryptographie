"""
A2 — RSA « manuel » avec e = 3 et sans rembourrage (vulnérable : lignes 49, 84-94).

c = m^3 mod n, avec m = clé AES de 128 bits. Comme m^3 < 2^384 est bien plus petit que
n (2048 bits), la réduction modulo n n'a jamais lieu : c = m^3 dans les entiers.
Une simple racine cubique entière de c redonne la clé AES — sans clé privée.
Le chiffrement est en plus déterministe : même clé -> même chiffré.
"""

import base64

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import commun


def racine_cubique_entiere(n: int) -> int:
    """Plus grand r tel que r^3 <= n (recherche dichotomique)."""
    bas, haut = 0, 1 << ((n.bit_length() + 2) // 3 + 1)
    while bas < haut:
        milieu = (bas + haut + 1) // 2
        if milieu ** 3 <= n:
            bas = milieu
        else:
            haut = milieu - 1
    return bas


def lire_cle_chiffree(valeur: str) -> int:
    if valeur.isdigit():                       # vulnérable : entier décimal
        return int(valeur)
    return int.from_bytes(base64.b64decode(valeur), "big")   # corrigé : octets OAEP


def attaque(mod) -> bool:
    commun.creer(mod, "alice", "bob")
    secret = "Virement prevu vendredi, ne pas en parler"
    msg = commun.envoyer(mod, "alice", "bob", secret)

    # 1) Déterminisme : même clé chiffrée deux fois
    cle_test = bytes(range(16)) if not commun.est_corrige(mod) else bytes(range(32))
    c1 = mod.chiffrer_cle_session(cle_test, "bob")
    c2 = mod.chiffrer_cle_session(cle_test, "bob")
    print("Même clé chiffrée deux fois -> chiffrés identiques ?", c1 == c2)

    # 2) Racine cubique sur la clé chiffrée interceptée
    c = lire_cle_chiffree(msg["cle_chiffree"])
    r = racine_cubique_entiere(c)
    if r ** 3 != c:
        print("c n'est pas un cube parfait : la racine cubique ne donne rien (OAEP + e=65537).")
        return False
    longueur = 32 if commun.est_corrige(mod) else 16
    cle = r.to_bytes(longueur, "big")
    print("Clé AES retrouvée par racine cubique :", cle.hex())
    nonce, aad = commun.nonce_et_aad(mod, msg)
    try:
        clair = AESGCM(cle).decrypt(nonce, mod.unb64(msg["chiffre"]), aad).decode()
    except InvalidTag:
        return False
    print("Message déchiffré par l'attaquant :", clair)
    return clair == secret


if __name__ == "__main__":
    commun.lancer("A2 - RSA textbook e=3 : racine cubique", attaque)
