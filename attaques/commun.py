"""
Outils communs aux scripts d'attaque.

Chaque script s'exécute contre une cible :
    python attaques/a1_cle_previsible.py --cible vulnerable
    python attaques/a1_cle_previsible.py --cible corrige
Il travaille dans un dossier temporaire (clés et messages de démonstration uniquement)
et termine par « ATTAQUE RÉUSSIE » (code 1) ou « ATTAQUE BLOQUÉE » (code 0).
"""

import argparse
import contextlib
import importlib.util
import io
import os
import sys
import tempfile
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent

# Mots de passe de démonstration (version corrigée seulement)
MDP = {"alice": b"demo-alice", "bob": b"demo-bob", "eve": b"demo-eve"}


def charger_cible(nom: str):
    """Charge vulnerable/messagerie.py ou corrige/messagerie.py comme module isolé."""
    chemin = RACINE / nom / "messagerie.py"
    spec = importlib.util.spec_from_file_location(f"messagerie_{nom}", chemin)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def est_corrige(mod) -> bool:
    return getattr(mod, "VERSION_CORRIGEE", False)


def creer(mod, *noms):
    for n in noms:
        if est_corrige(mod):
            mod.creer_utilisateur(n, MDP[n])
        else:
            mod.creer_utilisateur(n)


def envoyer(mod, de, a, texte):
    if est_corrige(mod):
        return mod.envoyer(de, a, texte, MDP[de])
    return mod.envoyer(de, a, texte)


def recevoir(mod, message, dest):
    """Renvoie (texte, sortie_console) ou lève l'exception de la cible."""
    tampon = io.StringIO()
    with contextlib.redirect_stdout(tampon):
        if est_corrige(mod):
            texte = mod.recevoir(message, dest, MDP[dest])
        else:
            texte = mod.recevoir(message, dest)
    return texte, tampon.getvalue()


def nonce_et_aad(mod, message):
    """Ce qu'un attaquant lit dans un message intercepté pour tenter AES-GCM."""
    if est_corrige(mod):
        return mod.unb64(message["nonce"]), mod.canonique(message["entete"])
    return mod.NONCE, None


def date_du_message(message):
    return message["entete"]["date"] if "entete" in message else message["date"]


def lancer(titre: str, attaque):
    """Point d'entrée commun : parse --cible, isole le dossier de travail, affiche le verdict."""
    p = argparse.ArgumentParser(description=titre)
    p.add_argument("--cible", choices=["vulnerable", "corrige"], default="vulnerable")
    args = p.parse_args()

    mod = charger_cible(args.cible)
    print(f"=== {titre} — cible : {args.cible} ===")
    ancien = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        try:
            reussie = attaque(mod)
        finally:
            os.chdir(ancien)
    print("\n>>> ATTAQUE RÉUSSIE" if reussie else "\n>>> ATTAQUE BLOQUÉE")
    sys.exit(1 if reussie else 0)
