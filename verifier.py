#!/usr/bin/env python3
"""Contrôles avant chaque commit de la traduction.

Compare le dépôt français au dojo d'origine cloné dans sources/upstream.
Ne dépend que de la bibliothèque standard ; le YAML est lu avec Ruby (présent sur macOS).
Options : --corriger remplace les espaces ordinaires par des espaces insécables
devant ; : ? ! » et après « (hors code). Code de sortie 0 si aucune erreur, 1 sinon.
"""

import collections
import json
import pathlib
import re
import subprocess
import sys

RACINE = pathlib.Path(__file__).resolve().parent
ORIGINE = RACINE / "sources" / "upstream"
DOJO_ID = "intro-re-pwn-fr"
DOJO_ORIGINE = "intro-re-pwn~5933fc84"
# Sections des descriptions de défis reprises telles quelles (texte d'origine du CTF).
MARQUEUR_ORIGINE = ("### Original challenge", "### Défi d'origine")
TIRETS_INTERDITS = ("—", "–")
INSECABLE = "\u00a0"
PONCTUATION = re.compile(r"(?<=[^\s\u00a0]) (?=[;:?!»])|(?<=«) (?=[^\s\u00a0])")
NOM = re.compile(r"^[\S ]{1,128}$")
ANGLAIS = re.compile(r"\b(the|and|you|your|this|that|with|which|from|into|will|are)\b", re.I)
CORRECTION = re.compile(r"(?:(?<=[^\s\u00a0])|\A) (?=[;:?!»])|(?<=«) (?=[^\s\u00a0])")
# Noms propres identiques dans les deux langues.
NOMS_INCHANGES = {"Shellcode", "Pwntools Shellcraft"}
# Gabarits cités comme du code dont les mots descriptifs sont traduits (anglais -> français).
CODE_TRADUIT = {
    "file:line:column: message": "fichier:ligne:colonne: message",
    "h i (space) t ...": "h i (espace) t ...",
    "syscall_name(arguments) = return value": "nom_du_syscall(arguments) = valeur de retour",
}
PERSONNEL = re.compile(r"\b(vous|votre|vos|tu|ton|ta|tes|toi)\b", re.I)

erreurs = []
avertissements = []


def lire_yaml(chemin):
    script = "puts JSON.generate(YAML.load_file(ARGV[0]))"
    resultat = subprocess.run(["ruby", "-ryaml", "-rjson", "-e", script, str(chemin)],
                              capture_output=True, text=True)
    if resultat.returncode:
        erreurs.append(f"{chemin.relative_to(RACINE)}: YAML invalide : {resultat.stderr.strip()[:300]}")
        return None
    return json.loads(resultat.stdout)


CLOTURE = re.compile(r"^[ \t]*```")


def segments(texte):
    """Découpe en (est_code, fragment) : blocs délimités et code en ligne sont du code."""
    morceaux, tampon, dans_bloc = [], [], False
    for ligne in texte.splitlines(keepends=True):
        if CLOTURE.match(ligne):
            if not dans_bloc:
                morceaux.append((False, "".join(tampon)))
                tampon = [ligne]
            else:
                tampon.append(ligne)
                morceaux.append((True, "".join(tampon)))
                tampon = []
            dans_bloc = not dans_bloc
        else:
            tampon.append(ligne)
    morceaux.append((dans_bloc, "".join(tampon)))
    resultat = []
    for est_code, fragment in morceaux:
        if est_code:
            resultat.append((True, fragment))
            continue
        position = 0
        for m in re.finditer(r"``.+?``|`(?:[^`\n]|\n(?!\s*\n))+`", fragment):
            resultat.append((False, fragment[position:m.start()]))
            resultat.append((True, m.group(0)))
            position = m.end()
        resultat.append((False, fragment[position:]))
    return resultat


def blocs(texte):
    return [re.sub(r"[ \t]+$", "", f, flags=re.M).strip("\n") for c, f in segments(texte) if c and CLOTURE.match(f)]


def en_ligne(texte):
    return collections.Counter(CODE_TRADUIT.get(x, x) for x in
                               (" ".join(f.strip("`").split()) for c, f in segments(texte) if c and not CLOTURE.match(f)))


def prose(texte):
    return "".join(f for c, f in segments(texte) if not c)


def liens(texte):
    p = prose(texte)
    return sorted(re.findall(r"\]\(([^)\s]+)", p) + [u.rstrip(".,;:") for u in re.findall(r"(?<![(\[])\bhttps?://[^\s)>\]]+", p)])


LIGNE_NOM = re.compile(r"^(\s*(?:- )?name:.*)$", re.M)


def corriger_typographie(texte):
    """Pose les espaces insécables, sauf dans les noms : pwn.college les y refuse."""
    texte = "".join(f if c else CORRECTION.sub(INSECABLE, f) for c, f in segments(texte))
    return LIGNE_NOM.sub(lambda m: m.group(1).replace(INSECABLE, " "), texte)


def verifier_texte(nom, original, traduit, partiel=False):
    """Compare un texte traduit à son original."""
    if not traduit or not traduit.strip():
        erreurs.append(f"{nom}: traduction vide")
        return
    if original.strip() == traduit.strip() and ANGLAIS.search(prose(original)):
        erreurs.append(f"{nom}: texte identique à l'original (non traduit)")
    bo, bt = blocs(original), blocs(traduit)
    if bo != bt:
        diff = next((i for i, (a, b) in enumerate(zip(bo, bt)) if a != b), min(len(bo), len(bt)))
        erreurs.append(f"{nom}: blocs de code différents de l'original ({len(bt)} au lieu de {len(bo)}, premier écart au bloc {diff + 1})")
    eo, et = en_ligne(original), en_ligne(traduit)
    manquants, ajoutes = sorted((eo - et).keys()), sorted((et - eo).keys())
    if set(eo) != set(et):
        erreurs.append(f"{nom}: code en ligne différent (manquants: {sorted(set(eo) - set(et))[:8]}, ajoutés: {sorted(set(et) - set(eo))[:8]})")
    elif manquants or ajoutes:
        avertissements.append(f"{nom}: nombre d'occurrences de code en ligne différent (en moins: {manquants[:5]}, en plus: {ajoutes[:5]})")
    if liens(original) != liens(traduit):
        erreurs.append(f"{nom}: liens différents de l'original ({sorted(set(liens(original)) ^ set(liens(traduit)))[:4]})")
    p = prose(traduit)
    if partiel:
        p = p.split(MARQUEUR_ORIGINE[1])[0]
    if any(t in p for t in TIRETS_INTERDITS):
        erreurs.append(f"{nom}: tiret long ou demi-cadratin interdit")
    for numero, ligne in enumerate(p.splitlines(), 1):
        if PONCTUATION.search(ligne) and "://" not in ligne:
            erreurs.append(f"{nom}: espace ordinaire avant ; : ? ! » ou après « : {ligne.strip()[:70]}")
            break
    for ligne in p.splitlines():
        mots = ANGLAIS.findall(ligne)
        if len(mots) >= 3 and not re.search(r"[éèàùçêô]", ligne) and not ligne.lstrip().startswith(("- [", "* [", "|")):
            avertissements.append(f"{nom}: ligne peut-être restée en anglais : {ligne.strip()[:90]}")
            break
    m = PERSONNEL.search(re.sub(r"\([^)]*\)|« [^»]*»|\"[^\"]*\"", "", p))
    if m:
        avertissements.append(f"{nom}: forme personnelle possible (« {m.group(0)} »)")


def verifier_nom(nom, valeur):
    if not isinstance(valeur, str) or not NOM.match(valeur):
        erreurs.append(f"{nom}: nom absent ou invalide (128 caractères au plus) : {valeur!r}")


def ressources_et_defis(module):
    """Retourne (défis, ressources hors défis) pour les deux écritures de module.yml."""
    defis = list(module.get("challenges") or [])
    autres = []
    for r in module.get("resources") or []:
        (defis if r.get("type") == "challenge" else autres).append(r)
    return defis, autres


def verifier():
    dojo = lire_yaml(RACINE / "dojo.yml")
    origine = lire_yaml(ORIGINE / "dojo.yml")
    if not dojo or not origine:
        return
    if dojo.get("id") != DOJO_ID:
        erreurs.append(f"dojo.yml: id attendu {DOJO_ID}")
    if dojo.get("type") != "public":
        erreurs.append("dojo.yml: type attendu public")
    if "import" in dojo:
        erreurs.append("dojo.yml: pas d'import de niveau dojo (réservé aux dojos officiels)")
    if dojo.get("image") != origine.get("image"):
        erreurs.append("dojo.yml: image différente de l'original")
    verifier_nom("dojo.yml", dojo.get("name"))
    if (ORIGINE / "DESCRIPTION.md").exists():
        verifier_texte("DESCRIPTION.md", (ORIGINE / "DESCRIPTION.md").read_text(), (RACINE / "DESCRIPTION.md").read_text())
    ids = [m["id"] for m in dojo.get("modules", [])]
    ids_origine = [m["id"] for m in origine.get("modules", [])]
    if ids != ids_origine:
        erreurs.append(f"dojo.yml: modules différents ou dans un autre ordre (attendu {ids_origine})")
    total = 0
    entiers = {m["id"] for m in dojo.get("modules", []) if "import" in m}
    for m in dojo.get("modules", []):
        if "import" in m:
            # Module importé en bloc depuis le dojo d'origine, donc affiché en anglais.
            avertissements.append(f"dojo.yml: module {m['id']} importé tel quel (non traduit)")
            if m["import"] != {"dojo": DOJO_ORIGINE, "module": m["id"]} or (RACINE / m["id"]).exists():
                erreurs.append(f"dojo.yml: import du module {m['id']} incorrect, ou dossier local en trop")
    for identifiant in ids_origine:
        if identifiant in entiers:
            continue
        mo = lire_yaml(ORIGINE / identifiant / "module.yml")
        mf = lire_yaml(RACINE / identifiant / "module.yml")
        if not mo or not mf:
            continue
        verifier_nom(f"{identifiant}/module.yml", mf.get("name"))
        if mf.get("name") == mo.get("name") and mo.get("name") not in NOMS_INCHANGES:
            erreurs.append(f"{identifiant}/module.yml: nom de module non traduit")
        if set(mf) != set(mo):
            erreurs.append(f"{identifiant}/module.yml: clés différentes de l'original ({sorted(set(mf) ^ set(mo))})")
        if "description" in mo:
            verifier_texte(f"{identifiant}/module.yml description", mo["description"], mf.get("description", ""))
        if (ORIGINE / identifiant / "DESCRIPTION.md").exists():
            chemin = RACINE / identifiant / "DESCRIPTION.md"
            verifier_texte(f"{identifiant}/DESCRIPTION.md", (ORIGINE / identifiant / "DESCRIPTION.md").read_text(),
                           chemin.read_text() if chemin.exists() else "")
        do, ro = ressources_et_defis(mo)
        df, rf = ressources_et_defis(mf)
        if [d["id"] for d in do] != [d["id"] for d in df]:
            erreurs.append(f"{identifiant}/module.yml: défis différents de l'original")
            continue
        for d in df:
            total += 1
            attendu = {"dojo": DOJO_ORIGINE, "module": identifiant, "challenge": d["id"]}
            if d.get("import") != attendu:
                erreurs.append(f"{identifiant}/module.yml: import du défi {d['id']} incorrect : {d.get('import')}")
            verifier_nom(f"{identifiant}/module.yml défi {d['id']}", d.get("name"))
            o = ORIGINE / identifiant / d["id"] / "DESCRIPTION.md"
            f = RACINE / identifiant / d["id"] / "DESCRIPTION.md"
            if not o.exists():
                avertissements.append(f"{identifiant}/{d['id']}: pas de DESCRIPTION.md dans l'original")
            elif not f.exists():
                erreurs.append(f"{identifiant}/{d['id']}/DESCRIPTION.md: fichier de traduction absent")
            else:
                to, tf = o.read_text(), f.read_text()
                partiel = MARQUEUR_ORIGINE[0] in to
                verifier_texte(f"{identifiant}/{d['id']}/DESCRIPTION.md", to, tf, partiel=partiel)
                if partiel:
                    if MARQUEUR_ORIGINE[1] not in tf:
                        erreurs.append(f"{identifiant}/{d['id']}/DESCRIPTION.md: section « Défi d'origine » absente")
                    elif to.count("\n") != tf.count("\n"):
                        erreurs.append(f"{identifiant}/{d['id']}/DESCRIPTION.md: nombre de lignes différent de l'original")
        if len(ro) != len(rf) or [r.get("type") for r in ro] != [r.get("type") for r in rf]:
            erreurs.append(f"{identifiant}/module.yml: ressources différentes de l'original ({len(rf)} au lieu de {len(ro)})")
            continue
        for numero, (o, f) in enumerate(zip(ro, rf), 1):
            verifier_nom(f"{identifiant}/module.yml ressource {numero}", f.get("name"))
            if set(o) != set(f):
                erreurs.append(f"{identifiant}/module.yml ressource {numero}: clés différentes de l'original")
            if o.get("name") == f.get("name") and o.get("name") not in NOMS_INCHANGES:
                erreurs.append(f"{identifiant}/module.yml ressource {numero}: nom non traduit")
            if "content" in o:
                verifier_texte(f"{identifiant}/module.yml ressource {numero} ({o.get('name')})", o["content"], f.get("content", ""))
    return total


def corriger():
    fichiers = [RACINE / "dojo.yml", *RACINE.glob("DESCRIPTION.md"), *RACINE.glob("*/module.yml"),
                *RACINE.glob("*/DESCRIPTION.md"), *RACINE.glob("*/*/DESCRIPTION.md")]
    modifies = 0
    for chemin in fichiers:
        if "sources" in chemin.relative_to(RACINE).parts:
            continue
        texte = chemin.read_text()
        if chemin.name == "DESCRIPTION.md" and MARQUEUR_ORIGINE[1] in texte:
            avant, apres = texte.split(MARQUEUR_ORIGINE[1], 1)
            nouveau = corriger_typographie(avant) + MARQUEUR_ORIGINE[1] + apres
        else:
            nouveau = corriger_typographie(texte)
        if nouveau != texte:
            chemin.write_text(nouveau)
            modifies += 1
    print(f"Typographie corrigée dans {modifies} fichier(s).")


if __name__ == "__main__":
    if "--corriger" in sys.argv:
        corriger()
    total = verifier()
    for a in avertissements:
        print("AVERTISSEMENT", a)
    for e in erreurs:
        print("ERREUR", e)
    print(f"{total} défis contrôlés, {len(erreurs)} erreur(s), {len(avertissements)} avertissement(s).")
    sys.exit(1 if erreurs else 0)
