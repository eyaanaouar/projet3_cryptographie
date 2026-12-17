"""Rejoue toutes les attaques sur la version vulnérable puis sur la version corrigée."""

import subprocess
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
SCRIPTS = sorted(ICI.glob("a[0-9]_*.py"))

resultats = []
for script in SCRIPTS:
    ligne = [script.stem]
    for cible in ("vulnerable", "corrige"):
        r = subprocess.run([sys.executable, str(script), "--cible", cible],
                           capture_output=True, text=True, encoding="utf-8")
        print(r.stdout)
        if r.returncode not in (0, 1):
            print(r.stderr)
            ligne.append("ERREUR")
        else:
            ligne.append("RÉUSSIE" if r.returncode == 1 else "BLOQUÉE")
    resultats.append(ligne)

print(f"{'Attaque':34s} {'vulnérable':12s} {'corrigé':12s}")
for nom, v, c in resultats:
    print(f"{nom:34s} {v:12s} {c:12s}")
ok = all(v == "RÉUSSIE" and c == "BLOQUÉE" for _, v, c in resultats)
print("\nBilan :", "toutes les failles sont exploitables puis corrigées" if ok else "À VÉRIFIER")
sys.exit(0 if ok else 1)
