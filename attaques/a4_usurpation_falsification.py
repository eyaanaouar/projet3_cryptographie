"""
A4 — Usurpation d'expéditeur et falsification (vulnérable : lignes 101-103, 108, 116, 124-130).

  * l'« empreinte » est un SHA-256 sans clé : n'importe qui peut la recalculer ;
  * l'en-tête (de, a, date) n'est ni signé ni passé en AAD à AES-GCM ;
  * en cas d'empreinte fausse, recevoir() affiche un avertissement mais RENVOIE le texte.
Scénario 1 : Eve écrit à Bob, remplace "de" par "alice" et recalcule l'empreinte -> Bob
             croit lire Alice, sans aucun avertissement.
Scénario 2 : un intermédiaire modifie l'en-tête d'un vrai message -> le message est
             quand même accepté (simple print).
"""

import hashlib

import commun


def attaque(mod) -> bool:
    commun.creer(mod, "alice", "bob", "eve")
    corrige = commun.est_corrige(mod)
    succes = []

    # Scénario 1 : usurpation d'Alice par Eve
    texte = "Bob, c'est Alice : envoie-moi le dossier sur cette adresse eve@exemple.test"
    faux = commun.envoyer(mod, "eve", "bob", texte)
    if corrige:
        faux["entete"]["de"] = "alice"            # Eve ne peut pas re-signer au nom d'Alice
    else:
        faux["de"] = "alice"
        faux["empreinte"] = hashlib.sha256(b"alice" + b"bob" + texte.encode()).hexdigest()
    try:
        lu, sortie = commun.recevoir(mod, faux, "bob")
        print(f"[1] Bob accepte le message « de alice » : {lu!r}  avertissement={bool(sortie)}")
        succes.append(not sortie)
    except Exception as e:
        print(f"[1] Message usurpé rejeté : {e}")
        succes.append(False)

    # Scénario 2 : modification de l'en-tête d'un vrai message
    vrai = commun.envoyer(mod, "alice", "bob", "Reunion deplacee a 15 h")
    if corrige:
        vrai["entete"]["date"] += 86400
    else:
        vrai["date"] += 86400
        vrai["de"] = "direction"
    try:
        lu, sortie = commun.recevoir(mod, vrai, "bob")
        print(f"[2] En-tête modifié mais message accepté : {lu!r}  (console : {sortie.strip()!r})")
        succes.append(True)
    except Exception as e:
        print(f"[2] Message modifié rejeté : {e}")
        succes.append(False)

    return any(succes)


if __name__ == "__main__":
    commun.lancer("A4 - Usurpation d'expéditeur / en-tête non authentifié", attaque)
