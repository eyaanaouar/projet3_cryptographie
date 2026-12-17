# Audit de QuickChat — Projet de cryptographie appliquée (sujet 3)

| Dossier | Contenu |
|---|---|
| `vulnerable/messagerie.py` | code fourni, non modifié (v0.3) |
| `corrige/messagerie.py` | version corrigée (AES-256-GCM, RSA-OAEP, RSA-PSS, clés protégées, anti-rejeu) |
| `attaques/` | 7 scripts d'attaque, chacun rejouable sur les deux versions |
| `tests/test_securite.py` | 26 tests automatiques des propriétés de sécurité de la version corrigée |
| `rapport/Rapport_audit_QuickChat.pdf` | rapport d'audit (version finale) |

## Installation

```bash
pip install cryptography pytest
```

## Lancement

```bash
# démonstration de la version corrigée (crée cles/ et messages/ dans le dossier courant)
python corrige/messagerie.py

# une attaque sur une cible donnée
python attaques/a1_cle_previsible.py --cible vulnerable
python attaques/a1_cle_previsible.py --cible corrige

# toutes les attaques, sur les deux versions, avec tableau récapitulatif
python attaques/lancer_toutes.py

# tests de sécurité
python -m pytest -v tests
```

Les scripts d'attaque travaillent dans un dossier temporaire, avec des utilisateurs et
mots de passe de démonstration uniquement. Ne pas déposer `cles/` ni `messages/` sur GitHub.

## Rapport

Le rapport d'audit final se trouve dans `rapport/Rapport_audit_QuickChat.pdf` : il présente les
7 failles identifiées, les attaques qui les exploitent, les corrections apportées et les résultats des tests.
