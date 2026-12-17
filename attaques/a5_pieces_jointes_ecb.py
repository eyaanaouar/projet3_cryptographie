"""
A5 — Pièces jointes : clé codée en dur + mode ECB (vulnérable : lignes 137-157).

  * CLE_PIECES_JOINTES = b"QuickChat2026!!!" est dans le code source : quiconque possède
    l'application (ou le dépôt) déchiffre TOUTES les pièces jointes de TOUS les utilisateurs ;
  * ECB chiffre chaque bloc de 16 octets indépendamment : des blocs clairs identiques
    donnent des blocs chiffrés identiques (fuite de structure) ;
  * aucune intégrité : les blocs peuvent être permutés / remplacés sans détection.
"""

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import commun

CLE_CONNUE = b"QuickChat2026!!!"   # lue dans le code source de l'application


def dechiffrer_avec_cle_du_code(chiffre: bytes) -> bytes | None:
    if len(chiffre) % 16:
        return None
    dec = Cipher(algorithms.AES(CLE_CONNUE), modes.ECB()).decryptor()
    clair = dec.update(chiffre) + dec.finalize()
    n = clair[-1]
    if not 1 <= n <= 16 or clair[-n:] != bytes([n]) * n:
        return None
    return clair[:-n]


def blocs(data: bytes):
    return [data[i:i + 16] for i in range(0, len(data), 16)]


def attaque(mod) -> bool:
    commun.creer(mod, "alice", "bob")
    contenu = b"NOTE:12/20......" * 2 + b"Releve de notes - confidentiel"
    if commun.est_corrige(mod):
        pj = mod.chiffrer_piece_jointe(contenu, "alice", "bob", commun.MDP["alice"], "releve.txt")
        chiffre = mod.unb64(pj["chiffre"])[:-16]
    else:
        pj = chiffre = mod.chiffrer_piece_jointe(contenu)

    # 1) Fuite de structure ECB
    b = blocs(chiffre)
    repetes = len(b) - len(set(b))
    print("Blocs chiffrés :", [x.hex()[:8] for x in b], "-> blocs répétés :", repetes)

    # 2) Déchiffrement avec la clé trouvée dans le code source
    clair = dechiffrer_avec_cle_du_code(chiffre)
    print("Déchiffrement avec la clé du code source :", clair)

    # 3) Falsification : on échange les deux premiers blocs
    modifie = False
    if not commun.est_corrige(mod) and len(b) >= 3:
        falsifie = b[1] + b[0] + b"".join(b[2:])
        print("Pièce jointe falsifiée acceptée :", mod.dechiffrer_piece_jointe(falsifie)[:20], "...")
        modifie = True

    return clair == contenu or repetes > 0 or modifie


if __name__ == "__main__":
    commun.lancer("A5 - Pièces jointes : clé en dur + AES-ECB", attaque)
