"""
Génère rapport/Rapport_audit_QuickChat.pdf à partir :
  - du code vulnérable (extraits avec numéros de ligne),
  - des sorties réelles des scripts d'attaque (rapport/sortie_attaques.txt),
  - du résultat des tests (rapport/sortie_tests.txt).
Lancer d'abord :  python attaques/lancer_toutes.py > rapport/sortie_attaques.txt
                  python -m pytest -v tests > rapport/sortie_tests.txt
"""

import re
import textwrap
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, Preformatted,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

ICI = Path(__file__).resolve().parent
RACINE = ICI.parent
SORTIE = ICI / "Rapport_audit_QuickChat.pdf"

# ----------------------------------------------------------------- polices
F = "C:/Windows/Fonts/"
for nom, fichier in [("Corps", "calibri.ttf"), ("Corps-B", "calibrib.ttf"),
                     ("Corps-I", "calibrii.ttf"), ("Corps-BI", "calibriz.ttf"),
                     ("Code", "consola.ttf"), ("Code-B", "consolab.ttf"),
                     ("Titre", "cambriab.ttf"), ("Sym", "seguisym.ttf")]:
    pdfmetrics.registerFont(TTFont(nom, F + fichier))
pdfmetrics.registerFontFamily("Corps", normal="Corps", bold="Corps-B",
                              italic="Corps-I", boldItalic="Corps-BI")

BLEU = colors.HexColor("#1F4E79")
GRIS = colors.HexColor("#5A5A5A")
FOND_CODE = colors.HexColor("#F4F6F8")
BORD = colors.HexColor("#C9D1DA")
GRAVITE = {"Critique": colors.HexColor("#B00020"), "Élevée": colors.HexColor("#D9480F"),
           "Moyenne": colors.HexColor("#B7791F"), "Faible": colors.HexColor("#5A6B7B")}

st = {
    "corps": ParagraphStyle("corps", fontName="Corps", fontSize=10.5, leading=14.2, spaceAfter=5),
    "petit": ParagraphStyle("petit", fontName="Corps", fontSize=9, leading=11.5),
    "cell": ParagraphStyle("cell", fontName="Corps", fontSize=9, leading=11.2),
    "cellb": ParagraphStyle("cellb", fontName="Corps-B", fontSize=9, leading=11.2, textColor=colors.white),
    "h1": ParagraphStyle("h1", fontName="Titre", fontSize=16, leading=20, textColor=BLEU,
                         spaceBefore=10, spaceAfter=8),
    "h2": ParagraphStyle("h2", fontName="Corps-B", fontSize=12.5, leading=16, textColor=BLEU,
                         spaceBefore=10, spaceAfter=4),
    "lab": ParagraphStyle("lab", fontName="Corps", fontSize=10.5, leading=14, spaceAfter=3,
                          leftIndent=0),
    "code": ParagraphStyle("code", fontName="Code", fontSize=7.8, leading=9.6),
    "puce": ParagraphStyle("puce", fontName="Corps", fontSize=10.5, leading=14, leftIndent=14,
                           bulletIndent=4, spaceAfter=2),
}


def P(txt, style="corps"):
    return Paragraph(txt, st[style])


def puces(items):
    return [Paragraph(t, st["puce"], bulletText="•") for t in items]


def bloc_code(texte, largeur=17 * cm):
    t = Table([[Preformatted(texte, st["code"])]], colWidths=[largeur])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), FOND_CODE),
                           ("BOX", (0, 0), (-1, -1), 0.5, BORD),
                           ("LEFTPADDING", (0, 0), (-1, -1), 6),
                           ("TOPPADDING", (0, 0), (-1, -1), 4),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    return t


def tableau(lignes, largeurs, entete=True, zebre=True):
    data = []
    for i, ligne in enumerate(lignes):
        style = "cellb" if (entete and i == 0) else "cell"
        data.append([c if not isinstance(c, str) else Paragraph(c, st[style]) for c in ligne])
    t = Table(data, colWidths=largeurs, repeatRows=1 if entete else 0)
    s = [("GRID", (0, 0), (-1, -1), 0.4, BORD), ("VALIGN", (0, 0), (-1, -1), "TOP"),
         ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
    if entete:
        s.append(("BACKGROUND", (0, 0), (-1, 0), BLEU))
    if zebre:
        for i in range(1 if entete else 0, len(data)):
            if i % 2 == 0:
                s.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor("#F7F9FB")))
    t.setStyle(TableStyle(s))
    return t


def pastille(g):
    return (f'<font color="{GRAVITE[g].hexval().replace("0x", "#")}"><b>{g}</b></font>')


# ----------------------------------------------------------------- sources réelles
CODE_VULN = (RACINE / "vulnerable" / "messagerie.py").read_text(encoding="utf-8").splitlines()


def extrait(*plages):
    morceaux = []
    for a, b in plages:
        morceaux.append("\n".join(f"{n:>3} | {CODE_VULN[n - 1]}" for n in range(a, b + 1)))
    return "\n   ...\n".join(morceaux)


SORTIE_ATT = (ICI / "sortie_attaques.txt").read_text(encoding="utf-8")


def sortie_attaque(prefixe, cible):
    blocs = re.split(r"(?m)^(?==== )", SORTIE_ATT)
    for b in blocs:
        if b.startswith(f"=== {prefixe} ") and f"cible : {cible} ===" in b.splitlines()[0]:
            lignes = []
            for l in b.strip().splitlines()[1:]:
                if l.strip():
                    lignes.append(l)
                if l.startswith(">>>"):
                    break
            return "\n".join("\n".join(textwrap.wrap(l, 108, subsequent_indent="    ")) or l
                             for l in lignes)
    return "(sortie introuvable)"


TESTS = (ICI / "sortie_tests.txt").read_text(encoding="utf-8")
m = re.search(r"(\d+) passed", TESTS)
NB_TESTS = m.group(1) if m else "?"
NB_ECHECS = re.search(r"(\d+) failed", TESTS)

# ----------------------------------------------------------------- vulnérabilités
VULNS = [
    dict(id="V1", titre="Clé de session générée par <i>random</i> et l'heure", g="Critique",
         lignes="18, 78–81", plages=[(18, 18), (78, 81)], script="A1",
         notion="Génération d'aléa (CSPRNG), entropie d'une clé",
         constat="<i>nouvelle_cle_session()</i> réinitialise le générateur Mersenne Twister du module "
                 "<i>random</i> avec <i>int(time.time())</i> puis tire 16 octets. La clé n'a donc que "
                 "quelques bits d'entropie (le nombre de secondes plausibles) et l'horodatage d'envoi est "
                 "publié en clair dans le champ <i>date</i>. De plus, <i>random</i> n'est pas un générateur "
                 "cryptographique : la documentation Python déconseille son usage pour la sécurité.",
         consequence="Toute personne qui intercepte un message le déchiffre en quelques millisecondes, "
                     "sans aucune clé privée : la confidentialité est nulle.",
         scenario="Eve capture le JSON d'un message (réseau ou dossier <i>messages/</i>). Elle teste les "
                  "graines <i>date − 120 … date + 120</i>, régénère chaque clé candidate et la valide grâce "
                  "au tag GCM (une mauvaise clé lève <i>InvalidTag</i>).",
         correction="Clé produite par <i>AESGCM.generate_key(bit_length=256)</i>, qui s'appuie sur "
                    "<i>os.urandom</i> (CSPRNG du système). Le module <i>random</i> n'est plus importé.",
         test="<i>test_cle_aes_256_bits_et_unique</i> (1 000 clés de 32 octets toutes distinctes) ; "
              "A1 rejouée : aucune des 241 graines ne donne la clé."),
    dict(id="V2", titre="RSA « manuel » avec e = 3 et sans rembourrage", g="Critique",
         lignes="49, 84–94", plages=[(49, 49), (84, 94)], script="A2",
         notion="RSA textbook, petit exposant public, padding OAEP",
         constat="La paire RSA est générée avec <i>public_exponent=3</i> et la clé de session est chiffrée "
                 "« à la main » par <i>pow(m, e, n)</i>, sans rembourrage. Comme m &lt; 2<super>128</super>, "
                 "m<super>3</super> &lt; 2<super>384</super> est très inférieur à n (2 048 bits) : la réduction "
                 "modulo n n'a jamais lieu et c = m<super>3</super> dans les entiers. Le chiffrement est "
                 "aussi déterministe.",
         consequence="Une simple racine cubique entière de <i>cle_chiffree</i> redonne la clé AES : tout "
                     "message est lisible par quiconque l'intercepte. Le déterminisme révèle aussi quand "
                     "deux messages partagent la même clé (cas de V1).",
         scenario="Eve lit <i>cle_chiffree</i> (entier décimal dans le JSON), calcule <font name='Sym'>⌊</font>c<super>1/3</super><font name='Sym'>⌋</font> "
                  "par dichotomie, vérifie r<super>3</super> = c puis déchiffre le message avec AES-GCM.",
         correction="RSA-3072 avec e = 65537 et RSA-OAEP (SHA-256, MGF1-SHA-256) via "
                    "<i>encrypt()/decrypt()</i> de <i>cryptography</i> : chiffrement probabiliste et "
                    "rembourré ; plus aucune arithmétique RSA manuelle.",
         test="<i>test_rsa_parametres</i>, <i>test_oaep_non_deterministe</i> ; A2 rejouée : c n'est plus "
              "un cube parfait et deux chiffrements de la même clé diffèrent."),
    dict(id="V3", titre="Nonce AES-GCM constant (réutilisation de nonce)", g="Élevée",
         lignes="30–31, 108, 126", plages=[(30, 31), (106, 108), (124, 126)], script="A3",
         notion="Unicité du nonce en mode GCM (CTR + GHASH)",
         constat="<i>NONCE = b\"\\x00\" * 12</i> est une constante utilisée pour tous les chiffrements "
                 "(l. 108) et déchiffrements (l. 126). GCM exige qu'un nonce ne soit jamais réutilisé "
                 "avec la même clé. Or, à cause de V1, tous les messages envoyés dans la même seconde "
                 "ont la même clé : la paire (clé, nonce) se répète.",
         consequence="Avec la même paire (clé, nonce), GCM produit le même flux CTR : "
                     "C<sub>1</sub> <font name='Sym'>⊕</font> C<sub>2</sub> = P<sub>1</sub> <font name='Sym'>⊕</font> P<sub>2</sub>. Connaissant un "
                     "message, on retrouve l'autre. La réutilisation permet aussi de retrouver la clé "
                     "d'authentification GHASH H, donc de forger des messages acceptés (attaque de Joux).",
         scenario="Alice envoie une notification automatique (texte connu) puis, dans la même seconde, "
                  "un message confidentiel. Eve calcule flux = C<sub>1</sub> <font name='Sym'>⊕</font> P<sub>1</sub> puis "
                  "P<sub>2</sub> = C<sub>2</sub> <font name='Sym'>⊕</font> flux : <b>exploitation complète (bonus)</b>.",
         correction="Nonce de 12 octets tiré par <i>os.urandom</i> à chaque chiffrement et stocké (base64) "
                    "avec le message ; clé AES fraîche par message : la paire (clé, nonce) ne se répète pas.",
         test="<i>test_nonces_jamais_reutilises</i> (50 messages, 50 nonces distincts de 12 octets) ; "
              "A3 rejouée : le texte reconstruit est du bruit."),
    dict(id="V4", titre="Aucune authentification : empreinte sans clé, en-tête hors AAD, simple avertissement",
         g="Élevée", lignes="101–103, 108, 116, 124–130", plages=[(101, 103), (108, 108), (124, 130)],
         script="A4", notion="Intégrité vs authenticité, MAC/signature, AAD",
         constat="L'« empreinte » est un SHA-256 <b>sans clé</b> de expéditeur‖destinataire‖texte : n'importe "
                 "qui peut la recalculer, ce n'est ni un MAC ni une signature. L'en-tête (de, a, date) n'est "
                 "pas passé en AAD (<i>None</i>, l. 108) et l'expéditeur n'est jamais authentifié : la clé "
                 "publique de Bob suffit pour lui écrire au nom de n'importe qui. Enfin, si l'empreinte est "
                 "fausse, <i>recevoir()</i> fait un <i>print</i> et renvoie quand même le texte. La "
                 "concaténation sans séparateur est de plus ambiguë (« al » + « icebob » = « alice » + « bob »).",
         consequence="Usurpation d'identité (« c'est Alice, envoie-moi le dossier »), modification de "
                     "l'expéditeur ou de la date d'un vrai message : l'utilisateur ne peut pas se fier à "
                     "ce qu'il lit.",
         scenario="Eve écrit à Bob, remplace <i>de</i> par <i>alice</i> et recalcule l'empreinte : Bob "
                  "affiche le message sans avertissement. Un intermédiaire modifie la date d'un vrai "
                  "message : seul un message console apparaît, le texte est accepté.",
         correction="En-tête {version, type, de, a, date, id} passé en AAD ; signature RSA-PSS (SHA-256, "
                    "MGF1-SHA-256, sel MAX_LENGTH) avec une paire dédiée, sur <i>json.dumps(…, "
                    "sort_keys=True)</i> de l'en-tête, du nonce, de la clé chiffrée et du chiffré ; "
                    "vérification <b>avant</b> tout déchiffrement ; toute anomalie lève "
                    "<i>MessageRejete</i> et aucun texte n'est renvoyé.",
         test="<i>test_rejet_si_champ_binaire_modifie</i> (4 cas), <i>test_rejet_si_entete_modifiee</i> "
              "(3 cas), <i>test_aad_verifiee_meme_avec_signature_valide</i>, <i>test_usurpation_expediteur</i>, "
              "<i>test_mauvais_destinataire</i> ; A4 rejouée : <i>InvalidSignature</i>."),
    dict(id="V5", titre="Pièces jointes : clé codée en dur, mode ECB, aucune intégrité", g="Critique",
         lignes="137–157", plages=[(137, 157)], script="A5",
         notion="Gestion des clés, modes opératoires (ECB), chiffrement authentifié",
         constat="Toutes les pièces jointes de tous les utilisateurs sont chiffrées avec une seule clé "
                 "écrite dans le code (<i>b\"QuickChat2026!!!\"</i>), en mode ECB, sans tag "
                 "d'authentification. <i>_retirer()</i> enlève le rembourrage sans le vérifier.",
         consequence="Quiconque possède le code (dépôt, exécutable, ancien employé) déchiffre toutes les "
                     "pièces jointes ; la clé ne peut pas être changée sans casser l'existant. ECB révèle "
                     "les blocs identiques et permet de permuter ou remplacer des blocs sans détection.",
         scenario="Eve déchiffre une pièce jointe interceptée avec la clé lue dans le code, observe deux "
                  "blocs chiffrés identiques et échange deux blocs : le fichier falsifié est accepté.",
         correction="Les pièces jointes suivent le schéma des messages : clé AES-256 fraîche, nonce "
                    "aléatoire, AES-GCM, clé chiffrée en RSA-OAEP pour le destinataire, nom du fichier "
                    "dans l'en-tête (AAD) et signature RSA-PSS. Plus de clé globale, d'ECB ni de "
                    "rembourrage manuel.",
         test="<i>test_piece_jointe_aller_retour</i>, <i>test_piece_jointe_modifiee_refusee</i>, "
              "<i>test_piece_jointe_renommee_refusee</i>, <i>test_piece_jointe_sans_motif_ecb</i> ; A5 rejouée."),
    dict(id="V6", titre="Clés privées enregistrées en clair", g="Élevée",
         lignes="51–55, 64–66", plages=[(51, 55), (64, 66)], script="A6",
         notion="Protection des clés au repos (PKCS#8 chiffré)",
         constat="<i>private_bytes(…, encryption_algorithm=NoEncryption())</i> écrit la clé privée en clair "
                 "(<i>BEGIN PRIVATE KEY</i>) et <i>load_pem_private_key(pem, password=None)</i> la relit "
                 "sans aucun secret.",
         consequence="Le vol d'un fichier (sauvegarde, poste partagé, commit Git par erreur, logiciel "
                     "malveillant) suffit à déchiffrer tous les messages passés et futurs de l'utilisateur.",
         scenario="Eve copie <i>cles/bob_prive.pem</i> et la charge directement avec <i>cryptography</i>.",
         correction="<i>BestAvailableEncryption(mot_de_passe)</i> (PKCS#8 chiffré), mot de passe "
                    "obligatoire et jamais stocké ; <i>.gitignore</i> exclut <i>cles/</i> et <i>*.pem</i>.",
         test="<i>test_cles_privees_chiffrees</i>, <i>test_mauvais_mot_de_passe</i>, "
              "<i>test_mot_de_passe_obligatoire</i> ; A6 rejouée."),
    dict(id="V7", titre="L'empreinte publiée révèle le texte clair", g="Moyenne",
         lignes="101–103, 116", plages=[(101, 103), (116, 116)], script="A7",
         notion="Hachage ≠ chiffrement, attaque par dictionnaire",
         constat="Le SHA-256 du texte clair est publié en clair à côté du chiffré. Un hachage est "
                 "déterministe et calculable par tous : il ne protège pas un message court ou prévisible.",
         consequence="Pour un message à faible entropie (oui/non, code PIN, montant, heure), l'attaquant "
                     "retrouve le texte par dictionnaire sans toucher au chiffrement, et voit si deux "
                     "messages sont identiques.",
         scenario="Eve hache « Code PIN de la carte : 0000 » … « 9999 » et retrouve le message en 428 essais.",
         correction="Champ supprimé : l'intégrité repose sur le tag GCM et la signature, qui ne révèlent "
                    "rien du clair.",
         test="<i>test_aucune_empreinte_du_clair</i> ; A7 rejouée."),
    dict(id="V8", titre="AES-128 au lieu de 256 bits, une seule paire RSA pour tous les usages", g="Faible",
         lignes="49, 79–81", plages=[(79, 81)], script="—",
         notion="Dimensionnement des clés, séparation des usages",
         constat="La clé de session fait 128 bits alors que la politique demande 256 bits ; chaque "
                 "utilisateur n'a qu'une paire RSA, qui servirait aussi à signer.",
         consequence="Marge de sécurité réduite (Grover ramène AES-128 à environ 64 bits face à un "
                     "ordinateur quantique) ; réutiliser une paire pour chiffrer et signer crée des "
                     "interactions entre usages.",
         scenario="Faiblesse de conception relevée en revue de code (pas d'exploitation directe).",
         correction="AES-256 ; deux paires RSA distinctes (chiffrement / signature).",
         test="<i>test_cle_aes_256_bits_et_unique</i>, <i>test_paires_chiffrement_et_signature_distinctes</i>."),
    dict(id="V9", titre="Pas d'anti-rejeu, messages écrasés dans la même seconde", g="Faible",
         lignes="118–120, 124–130", plages=[(118, 120)], script="A3*",
         notion="Fraîcheur des messages, identifiants uniques",
         constat="Le fichier d'un message est nommé <i>expediteur_destinataire_seconde.json</i> : deux "
                 "messages envoyés dans la même seconde s'écrasent (constaté pendant A3). Rien n'empêche "
                 "de présenter deux fois le même message.",
         consequence="Perte silencieuse de messages ; un attaquant peut rejouer un ancien message "
                     "(« ouvre la porte », « confirme le virement »).",
         scenario="Eve renvoie à Bob une copie d'un message authentique déjà lu : il est de nouveau accepté.",
         correction="Identifiant aléatoire de 128 bits par message, inclus dans l'en-tête signé et utilisé "
                    "comme nom de fichier ; registre des identifiants acceptés : un rejeu lève "
                    "<i>MessageRejete</i> (protection du bonus).",
         test="<i>test_messages_ne_s_ecrasent_pas</i>, <i>test_rejeu_refuse</i>."),
]

ATTAQUES = [("A1", "a1_cle_previsible", "V1"), ("A2", "a2_rsa_e3_racine_cubique", "V2"),
            ("A3", "a3_reutilisation_nonce", "V3 (+V9)"), ("A4", "a4_usurpation_falsification", "V4"),
            ("A5", "a5_pieces_jointes_ecb", "V5"), ("A6", "a6_cles_privees_en_clair", "V6"),
            ("A7", "a7_empreinte_dictionnaire", "V7")]


# ----------------------------------------------------------------- mise en page
def pied(canvas, doc):
    canvas.saveState()
    canvas.setFont("Corps", 8.5)
    canvas.setFillColor(GRIS)
    if doc.page > 1:
        canvas.drawString(2 * cm, 1.2 * cm, "Audit de sécurité de QuickChat — Projet de cryptographie appliquée, ECE 2026")
        canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"{doc.page}")
        canvas.setStrokeColor(BORD)
        canvas.line(2 * cm, 1.5 * cm, A4[0] - 2 * cm, 1.5 * cm)
    canvas.restoreState()


def construire():
    h = []
    # ------------------------------------------------ page de garde
    h += [Spacer(1, 4.5 * cm),
          P('<font color="#1F4E79" size="11">ECE · APPLIED CRYPTOGRAPHY · 2026</font>'),
          Spacer(1, 6),
          Paragraph("Rapport d'audit de sécurité<br/>de la messagerie QuickChat",
                    ParagraphStyle("t", fontName="Titre", fontSize=26, leading=32, textColor=BLEU)),
          Spacer(1, 10),
          P('<font size="13" color="#5A5A5A">Sujet 3 — Audit d\'une application vulnérable : '
            'repérage, démonstration et correction des failles cryptographiques</font>'),
          Spacer(1, 2.2 * cm)]
    garde = tableau([
        ["Équipe", "Eya NAOUAR — [nom du binôme à compléter]"],
        ["Enseignante", "Dr Hanane ZERDOUM"],
        ["Code audité", "QuickChat v0.3, <i>messagerie.py</i> (174 lignes), fourni sur Boostcamp"],
        ["Environnement", "Windows 11, Python 3.13.14, cryptography 51.0.1, pytest 9.2.0"],
        ["Date", "17 décembre 2026 — soutenance du 18 décembre 2026"],
    ], [4 * cm, 13 * cm], entete=False, zebre=False)
    h += [garde, Spacer(1, 1.5 * cm),
          P(f"<b>En bref.</b> 9 vulnérabilités relevées, dont 3 critiques. 7 sont démontrées par des scripts "
            f"qui réussissent sur le code fourni et échouent sur la version corrigée ; {NB_TESTS} tests "
            f"automatiques vérifient les propriétés de sécurité de la version corrigée "
            f"({'tous réussis' if not NB_ECHECS else 'des échecs subsistent'})."),
          PageBreak()]

    # ------------------------------------------------ 1. synthèse
    h.append(P("1. Synthèse", "h1"))
    h.append(P("QuickChat prétend offrir un chiffrement hybride (AES + RSA) et un contrôle d'intégrité. "
               "En pratique, <b>chacune de ces protections peut être contournée</b> : la clé AES est "
               "devinable (V1) et récupérable sans clé privée (V2), le flux de clé se répète (V3), "
               "l'expéditeur n'est pas authentifié (V4), les pièces jointes sont lisibles par quiconque "
               "possède le code (V5) et les clés privées sont stockées en clair (V6). Un attaquant passif "
               "qui intercepte un message en lit donc le contenu de <b>trois façons indépendantes</b>."))
    lignes = [["ID", "Vulnérabilité", "Lignes", "Notion de cryptographie", "Gravité", "Script"]]
    for v in VULNS:
        lignes.append([v["id"], v["titre"], v["lignes"], v["notion"], pastille(v["g"]), v["script"]])
    h.append(tableau(lignes, [1 * cm, 5.6 * cm, 2.2 * cm, 4.6 * cm, 1.7 * cm, 1.3 * cm]))
    h.append(Spacer(1, 6))
    h.append(P("<b>Échelle de gravité.</b> <i>Critique</i> : confidentialité ou authenticité perdue pour "
               "tous les messages, par un attaquant passif, sans prérequis. <i>Élevée</i> : exploitation "
               "réaliste sous une condition (même seconde, accès au disque, attaquant actif). "
               "<i>Moyenne</i> : fuite partielle dépendant du contenu. <i>Faible</i> : faiblesse de "
               "conception ou de disponibilité sans exploitation directe. "
               "* V9 a été observée pendant A3 (fichiers écrasés).", "petit"))

    h.append(P("2. Périmètre et méthode", "h1"))
    h += puces([
        "<b>Périmètre</b> : <i>vulnerable/messagerie.py</i> tel que fourni (non modifié). Attaques menées "
        "uniquement sur ce code, dans un dossier temporaire, avec des utilisateurs et données de démonstration.",
        "<b>Revue de code</b> ligne à ligne, en confrontant chaque opération aux règles du cadre commun "
        "(AES-GCM 256 bits et nonce unique de 12 octets, RSA ≥ 2 048 bits, OAEP/PSS avec SHA-256, CSPRNG, "
        "clés privées protégées, AAD, représentation déterministe pour signer).",
        "<b>Preuve par script</b> : chaque attaque <i>attaques/aN_*.py</i> accepte <i>--cible vulnerable</i> "
        "ou <i>--cible corrige</i>, applique <b>la même technique</b> aux deux versions et conclut "
        "« ATTAQUE RÉUSSIE » ou « ATTAQUE BLOQUÉE ». <i>lancer_toutes.py</i> rejoue l'ensemble.",
        "<b>Correction</b> : <i>corrige/messagerie.py</i>, uniquement avec les primitives de "
        "<i>cryptography</i>, puis <b>tests de non-régression</b> (<i>tests/test_securite.py</i>).",
    ])
    h.append(PageBreak())

    # ------------------------------------------------ 3. détail
    h.append(P("3. Vulnérabilités détaillées", "h1"))
    h.append(P("Pour chaque faille : lignes concernées et extrait du code fourni, notion en jeu, "
               "conséquence pour l'utilisateur, scénario d'attaque, sortie réelle du script, correction "
               "et test qui empêche la faille de réapparaître."))
    sorties = {"V1": "A1", "V2": "A2", "V3": "A3", "V4": "A4", "V5": "A5", "V6": "A6", "V7": "A7"}
    titres_attaque = {"A1": "A1 - Clé", "A2": "A2 - RSA", "A3": "A3 - Réutilisation", "A4": "A4 - Usurpation",
                      "A5": "A5 - Pièces", "A6": "A6 - Clés", "A7": "A7 - Empreinte"}
    for v in VULNS:
        tete = [P(f'{v["id"]} · {v["titre"]}', "h2"),
                P(f'Gravité : {pastille(v["g"])} &nbsp;·&nbsp; Lignes : <b>{v["lignes"]}</b> '
                  f'&nbsp;·&nbsp; Notion : {v["notion"]}', "petit"),
                Spacer(1, 4), bloc_code(extrait(*v["plages"])), Spacer(1, 4)]
        h.append(KeepTogether(tete))
        h.append(P(f'<b>Constat.</b> {v["constat"]}'))
        h.append(P(f'<b>Conséquence pour l\'utilisateur.</b> {v["consequence"]}'))
        h.append(P(f'<b>Scénario d\'attaque.</b> {v["scenario"]}'))
        if v["id"] in sorties:
            a = sorties[v["id"]]
            pre = titres_attaque[a]
            h.append(KeepTogether([
                P(f'<b>Preuve</b> — <i>python attaques/{dict((x, y) for x, y, _ in ATTAQUES)[a]}.py</i>', "petit"),
                Spacer(1, 2),
                bloc_code("# --cible vulnerable\n" + sortie_attaque(pre, "vulnerable")
                          + "\n\n# --cible corrige\n" + sortie_attaque(pre, "corrige"))]))
            h.append(Spacer(1, 4))
        h.append(P(f'<b>Correction.</b> {v["correction"]}'))
        h.append(P(f'<b>Test de non-régression.</b> {v["test"]}'))

    # ------------------------------------------------ 4. version corrigée
    h.append(PageBreak())
    h.append(P("4. Architecture de la version corrigée", "h1"))
    h.append(P("La version corrigée conserve les fonctions de QuickChat (créer un utilisateur, envoyer, "
               "recevoir, chiffrer / déchiffrer une pièce jointe) mais repose sur un schéma hybride "
               "<b>chiffrer puis signer</b>, entièrement réalisé avec <i>cryptography</i>."))
    h.append(P("<b>Envoi</b> (fonction <i>_sceller</i>)", "lab"))
    h += puces([
        "construction de l'en-tête lisible {version, type, de, a, date, id aléatoire 128 bits} ;",
        "clé AES-256 fraîche (<i>AESGCM.generate_key</i>) et nonce de 12 octets (<i>os.urandom</i>) ;",
        "AES-GCM sur le contenu avec <i>AAD = json.dumps(entete, sort_keys=True)</i> ;",
        "clé AES chiffrée pour le destinataire en RSA-OAEP (clé publique de <b>chiffrement</b>) ;",
        "signature RSA-PSS (clé privée de <b>signature</b> de l'expéditeur) sur la représentation déterministe "
        "de {entete, nonce, cle_chiffree, chiffre}, champs binaires en base64.",
    ])
    h.append(P("<b>Réception</b> (fonction <i>_ouvrir</i>) — l'ordre des contrôles est volontaire", "lab"))
    h += puces([
        "format, type et destinataire attendus ;",
        "vérification de la signature avec la clé publique de signature de l'expéditeur déclaré, <b>avant</b> "
        "tout déchiffrement (on n'utilise pas la clé privée sur des données non authentifiées) ;",
        "anti-rejeu : identifiant déjà accepté → refus ;",
        "déchiffrement OAEP de la clé, puis AES-GCM avec la même AAD ; tag invalide → refus ;",
        "toute erreur lève <i>MessageRejete</i> : aucun texte douteux n'est rendu à l'utilisateur.",
    ])
    h.append(P("<b>Exemple de message produit</b> (sortie de <i>python corrige/messagerie.py</i>, tronquée)", "lab"))
    h.append(bloc_code(
        '{\n  "entete": {"version": 1, "type": "message", "de": "alice", "a": "bob",\n'
        '              "date": 1797522780, "id": "72b645eeb2e913c0452f1bbf20411463"},\n'
        '  "nonce": "3ejDzCCjckzsIGmk",\n'
        '  "cle_chiffree": "d5yGD+6DxndYtcn//GfAkSl+peAoDXR65xljK5YB4qbC...",   (384 octets, OAEP)\n'
        '  "chiffre": "...",                                                 (texte + tag GCM 16 octets)\n'
        '  "signature": "..."                                                (384 octets, PSS)\n}\n'
        'Bob lit : Rendez-vous demain a 10 h devant la salle B12.\n'
        'Second envoi du même message : rejeu détecté : message déjà reçu'))
    h.append(P("4.1 Choix cryptographiques", "h2"))
    h.append(tableau([
        ["Élément", "Choix", "Justification"],
        ["Chiffrement du contenu", "AES-256-GCM, nonce 12 octets aléatoire",
         "Chiffrement authentifié (confidentialité + intégrité). 256 bits : exigence du sujet et marge face à "
         "Grover. Nonce de 96 bits : taille recommandée par NIST SP 800-38D ; clé fraîche par message."],
        ["Échange de la clé AES", "RSA-OAEP, SHA-256, MGF1-SHA-256",
         "Rembourrage probabiliste prouvé sûr (IND-CCA2) ; supprime l'attaque par racine cubique et le "
         "déterminisme. OAEP ne chiffre que la petite clé AES."],
        ["Taille / exposant RSA", "3 072 bits, e = 65537",
         "≥ 2 048 exigé ; 3 072 bits ≈ 128 bits de sécurité (NIST SP 800-57), cohérent avec AES ; "
         "65537 est l'exposant standard."],
        ["Authenticité", "RSA-PSS, SHA-256, sel MAX_LENGTH",
         "Prouve l'expéditeur et couvre en-tête, nonce, clé chiffrée et chiffré ; une paire distincte de "
         "celle de chiffrement (séparation des usages)."],
        ["En-tête", "AAD de GCM + signé",
         "Lisible pour le routage mais authentifié deux fois : toute modification fait échouer le tag et la signature."],
        ["Représentation signée", "json.dumps(…, sort_keys=True), base64",
         "Mêmes octets chez l'émetteur et le vérifieur ; pas d'ambiguïté de concaténation (cf. V4)."],
        ["Aléa", "os.urandom / AESGCM.generate_key", "Générateur cryptographique du système, imprévisible."],
        ["Clés privées", "PKCS#8 + BestAvailableEncryption",
         "Clés chiffrées au repos par un mot de passe ; inutilisables si le fichier est volé seul."],
        ["Rejeu", "id aléatoire signé + registre", "Un message déjà accepté est refusé (bonus)."],
    ], [3.3 * cm, 4.2 * cm, 9.5 * cm]))
    h.append(P("4.2 Éléments secrets et éléments transmis", "h2"))
    h.append(tableau([
        ["Donnée", "Statut", "Où / comment"],
        ["Clés privées RSA (chiffrement, signature)", "Secret", "Disque, PKCS#8 chiffré par mot de passe"],
        ["Mot de passe de l'utilisateur", "Secret", "Saisi à l'usage, jamais stocké"],
        ["Clé AES de session", "Secret", "Mémoire uniquement ; ne circule que chiffrée en RSA-OAEP"],
        ["Texte clair, pièce jointe", "Secret", "Ne circule que chiffré en AES-GCM"],
        ["Clés publiques RSA", "Public", "Dossier cles/ (supposé de confiance, voir limites)"],
        ["En-tête (de, a, date, id, type, nom de fichier)", "Transmis, lisible", "Authentifié : AAD + signature"],
        ["Nonce, clé chiffrée, chiffré + tag, signature", "Transmis", "JSON, base64 ; publics sans danger"],
    ], [6.2 * cm, 3 * cm, 7.8 * cm]))

    # ------------------------------------------------ 5. résultats
    h.append(P("5. Résultats : attaques rejouées et tests", "h1"))
    res = {}
    for ligne in SORTIE_ATT.splitlines():
        mm = re.match(r"^(a\d_\S+)\s+(\S+)\s+(\S+)\s*$", ligne)
        if mm:
            res[mm.group(1)] = (mm.group(2), mm.group(3))
    lignes = [["Script", "Faille", "Sur le code fourni", "Sur la version corrigée"]]
    for a, nom, v in ATTAQUES:
        vu, co = res.get(nom, ("?", "?"))
        lignes.append([f"{a} · <i>{nom}.py</i>", v,
                       f'<font color="#B00020"><b>{vu}</b></font>',
                       f'<font color="#1B7F3B"><b>{co}</b></font>'])
    h.append(tableau(lignes, [6.6 * cm, 2.2 * cm, 4.1 * cm, 4.1 * cm]))
    h.append(Spacer(1, 6))
    h.append(P(f"<b>Tests automatiques</b> (<i>python -m pytest -v tests</i>) : <b>{NB_TESTS} tests réussis</b>"
               f"{'' if not NB_ECHECS else ', ' + NB_ECHECS.group(1) + ' en échec'}. Ils couvrent : "
               "aller-retour message et pièce jointe ; taille et unicité des clés AES ; unicité et taille des "
               "nonces ; paramètres RSA ; paires distinctes ; OAEP non déterministe ; clés privées chiffrées, "
               "mauvais mot de passe, mot de passe obligatoire ; rejet de toute modification du chiffré, du "
               "nonce, de la clé chiffrée, de la signature et de chaque champ de l'en-tête ; AAD vérifiée même "
               "si l'attaquant re-signe ; usurpation ; mauvais destinataire ; rejeu ; pièce jointe modifiée ou "
               "renommée ; absence de motif ECB ; absence d'empreinte du clair ; absence d'écrasement."))

    # ------------------------------------------------ 6. limites
    h.append(P("6. Limites connues de la version corrigée", "h1"))
    h += puces([
        "<b>Confiance dans les clés publiques</b> : elles sont lues dans <i>cles/</i> sans certificat. Un "
        "attaquant capable de remplacer <i>bob_chiffrement_public.pem</i> réalise une attaque de l'homme du "
        "milieu. Piste : annuaire et certificats signés par une autorité, ou empreintes comparées hors bande.",
        "<b>Pas de confidentialité persistante</b> : si la clé privée de chiffrement et son mot de passe sont "
        "compromis, tout l'historique est lisible. Piste : ECDH X25519 éphémère + HKDF (bonus).",
        "<b>Métadonnées visibles</b> : expéditeur, destinataire, date, nom et taille de la pièce jointe sont "
        "authentifiés mais pas chiffrés.",
        "<b>Fraîcheur</b> : la date n'est pas comparée à l'horloge ; l'anti-rejeu repose sur un registre local "
        "qui croît sans purge et peut être effacé par qui a accès au disque.",
        "<b>Mot de passe</b> : la protection dépend de sa robustesse ; <i>BestAvailableEncryption</i> choisit "
        "lui-même la dérivation de clé, sans paramètres réglables (piste : Scrypt avec sel aléatoire).",
        "<b>Non-répudiation</b> : la signature PSS prouve à un tiers qu'Alice a écrit le message, ce qui n'est "
        "pas toujours souhaitable pour une messagerie privée.",
        "<b>Hors périmètre</b> : poste compromis, canaux auxiliaires, menace quantique sur RSA (« récolter "
        "maintenant, déchiffrer plus tard »).",
    ])

    # ------------------------------------------------ 7. organisation / sources
    h.append(P("7. Répartition du travail", "h1"))
    h.append(tableau([
        ["Membre", "Contributions"],
        ["Eya NAOUAR", "[à compléter — ex. revue de code, scripts A1–A4, version corrigée, rapport]"],
        ["[Binôme]", "[à compléter — ex. scripts A5–A7, tests automatiques, README, démonstration]"],
    ], [4 * cm, 13 * cm]))
    h.append(P("8. Sources et outils", "h1"))
    h += puces([
        "Documentation <i>cryptography</i> : AEAD (AESGCM), RSA (OAEP, PSS), sérialisation des clés — "
        "cryptography.io/en/latest/hazmat/primitives/.",
        "Documentation Python, module <i>random</i> : avertissement sur son usage en sécurité (module <i>secrets</i>).",
        "NIST SP 800-38D (GCM) : unicité des IV. NIST SP 800-57 Part 1 Rev. 5 : tailles de clés.",
        "RFC 8017 (PKCS #1 v2.2) : RSAES-OAEP et RSASSA-PSS.",
        "D. Boneh, « Twenty Years of Attacks on the RSA Cryptosystem », Notices of the AMS, 1999 (petit exposant).",
        "A. Joux, « Authentication Failures in NIST version of GCM », 2006 (réutilisation de nonce).",
        "Cours et TP du module de cryptographie appliquée, ECE 2026.",
        "<b>Assistant d'IA</b> : Claude (Anthropic) a été utilisé pour assister la revue du code, l'écriture "
        "des scripts d'attaque, des tests et la mise en forme de ce rapport. Toutes les sorties présentées "
        "ont été obtenues en exécutant réellement les scripts ; le code a été relu et compris par l'équipe.",
    ])
    h.append(P("Annexe — reproduire les résultats", "h2"))
    h.append(bloc_code("pip install cryptography pytest reportlab\n"
                       "python attaques/lancer_toutes.py          # 7 attaques x 2 versions + tableau\n"
                       "python -m pytest -v tests                 # tests de sécurité de la version corrigée\n"
                       "python corrige/messagerie.py              # démonstration de la version corrigée\n"
                       "python rapport/generer_rapport.py         # régénère ce PDF"))
    return h


doc = SimpleDocTemplate(str(SORTIE), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                        topMargin=1.8 * cm, bottomMargin=2 * cm,
                        title="Rapport d'audit de sécurité — QuickChat", author="Eya Naouar")
doc.build(construire(), onFirstPage=pied, onLaterPages=pied)
print("PDF généré :", SORTIE)
