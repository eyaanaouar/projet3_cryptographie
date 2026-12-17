"""
Tests des propriétés de sécurité de la version corrigée.
Lancement : python -m pytest -v tests
"""

import base64
import copy
import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

RACINE = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("qc", RACINE / "corrige" / "messagerie.py")
qc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(qc)

MDP = {"alice": b"demo-alice", "bob": b"demo-bob", "eve": b"demo-eve"}


@pytest.fixture(scope="module")
def dossier_cles(tmp_path_factory):
    d = tmp_path_factory.mktemp("cles")
    qc.DOSSIER_CLES = d
    for u in MDP:
        qc.creer_utilisateur(u, MDP[u])
    return d


@pytest.fixture(autouse=True)
def dossier_messages(tmp_path, dossier_cles):
    qc.DOSSIER_MESSAGES = tmp_path / "messages"


def _flip(b64txt: str, pos: int = 0) -> str:
    b = bytearray(base64.b64decode(b64txt))
    b[pos] ^= 0x01
    return base64.b64encode(bytes(b)).decode()


def nouveau(texte="Bonjour Bob"):
    return qc.envoyer("alice", "bob", texte, MDP["alice"])


# --- Fonctionnement nominal -------------------------------------------------

def test_aller_retour():
    assert qc.recevoir(nouveau("Salut !"), "bob", MDP["bob"]) == "Salut !"


def test_piece_jointe_aller_retour():
    pj = qc.chiffrer_piece_jointe(b"\x00" * 1000, "alice", "bob", MDP["alice"], "a.bin")
    assert qc.dechiffrer_piece_jointe(pj, "bob", MDP["bob"]) == b"\x00" * 1000


# --- Paramètres cryptographiques (V1, V2, V8) -------------------------------

def test_cle_aes_256_bits_et_unique():
    cles = {qc.nouvelle_cle_session() for _ in range(1000)}
    assert len(cles) == 1000 and all(len(k) == 32 for k in cles)


def test_nonces_jamais_reutilises():
    nonces = [nouveau(f"m{i}")["nonce"] for i in range(50)]
    assert len(set(nonces)) == 50
    assert all(len(base64.b64decode(n)) == 12 for n in nonces)


def test_rsa_parametres(dossier_cles):
    for usage in ("chiffrement", "signature"):
        pub = qc.charger_cle_publique("alice", usage)
        assert pub.key_size >= 2048 and pub.public_numbers().e == 65537


def test_paires_chiffrement_et_signature_distinctes():
    a = qc.charger_cle_publique("alice", "chiffrement").public_numbers().n
    b = qc.charger_cle_publique("alice", "signature").public_numbers().n
    assert a != b


def test_oaep_non_deterministe():
    k = qc.nouvelle_cle_session()
    assert qc.chiffrer_cle_session(k, "bob") != qc.chiffrer_cle_session(k, "bob")


# --- Clés privées (V7) ------------------------------------------------------

def test_cles_privees_chiffrees(dossier_cles):
    for f in Path(dossier_cles).glob("*prive.pem"):
        assert b"ENCRYPTED PRIVATE KEY" in f.read_bytes()
        with pytest.raises(TypeError):
            serialization.load_pem_private_key(f.read_bytes(), password=None)


def test_mauvais_mot_de_passe():
    with pytest.raises(qc.MessageRejete):
        qc.recevoir(nouveau(), "bob", b"mauvais")


def test_mot_de_passe_obligatoire():
    with pytest.raises(ValueError):
        qc.creer_utilisateur("zoe", b"")


# --- Intégrité et authenticité (V4) -----------------------------------------

@pytest.mark.parametrize("champ", ["chiffre", "nonce", "cle_chiffree", "signature"])
def test_rejet_si_champ_binaire_modifie(champ):
    m = nouveau()
    m[champ] = _flip(m[champ])
    with pytest.raises(qc.MessageRejete):
        qc.recevoir(m, "bob", MDP["bob"])


@pytest.mark.parametrize("cle,valeur", [("de", "eve"), ("date", 0), ("id", "00" * 16)])
def test_rejet_si_entete_modifiee(cle, valeur):
    m = nouveau()
    m["entete"][cle] = valeur
    with pytest.raises(qc.MessageRejete):
        qc.recevoir(m, "bob", MDP["bob"])


def test_aad_verifiee_meme_avec_signature_valide():
    """Même si l'attaquant re-signe (ici Alice elle-même), un en-tête différent de l'AAD échoue."""
    m = nouveau()
    m["entete"]["date"] += 1
    sig = qc.charger_cle_privee("alice", "signature", MDP["alice"])
    m["signature"] = qc.b64(sig.sign(qc.canonique(qc._corps(m)), qc.PSS, qc.hashes.SHA256()))
    with pytest.raises(qc.MessageRejete):
        qc.recevoir(m, "bob", MDP["bob"])


def test_usurpation_expediteur():
    m = qc.envoyer("eve", "bob", "Je suis Alice", MDP["eve"])
    m["entete"]["de"] = "alice"
    with pytest.raises(qc.MessageRejete):
        qc.recevoir(m, "bob", MDP["bob"])


def test_mauvais_destinataire():
    with pytest.raises(qc.MessageRejete):
        qc.recevoir(nouveau(), "eve", MDP["eve"])


def test_rejeu_refuse():
    m = nouveau()
    qc.recevoir(copy.deepcopy(m), "bob", MDP["bob"])
    with pytest.raises(qc.MessageRejete):
        qc.recevoir(m, "bob", MDP["bob"])


def test_piece_jointe_modifiee_refusee():
    pj = qc.chiffrer_piece_jointe(b"A" * 64, "alice", "bob", MDP["alice"], "a.txt")
    pj["chiffre"] = _flip(pj["chiffre"], 5)
    with pytest.raises(qc.MessageRejete):
        qc.dechiffrer_piece_jointe(pj, "bob", MDP["bob"])


def test_piece_jointe_renommee_refusee():
    pj = qc.chiffrer_piece_jointe(b"data", "alice", "bob", MDP["alice"], "a.txt")
    pj["entete"]["nom_fichier"] = "b.exe"
    with pytest.raises(qc.MessageRejete):
        qc.dechiffrer_piece_jointe(pj, "bob", MDP["bob"])


# --- Confidentialité (V5, V9) -----------------------------------------------

def test_piece_jointe_sans_motif_ecb():
    pj = qc.chiffrer_piece_jointe(b"B" * 128, "alice", "bob", MDP["alice"])
    c = base64.b64decode(pj["chiffre"])[:-16]
    blocs = [c[i:i + 16] for i in range(0, len(c), 16)]
    assert len(set(blocs)) == len(blocs)


def test_aucune_empreinte_du_clair():
    m = nouveau("oui")
    assert "empreinte" not in json.dumps(m)
    assert "oui" not in json.dumps(m)


def test_messages_ne_s_ecrasent_pas():
    nouveau("1"); nouveau("2")
    assert len(list(qc.DOSSIER_MESSAGES.glob("*.json"))) == 2
