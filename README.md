# Intro to Reverse Engineering & Binary Exploitation (français)

Traduction française du dojo communautaire [Intro to Reverse Engineering & Binary Exploitation](https://pwn.college/intro-re-pwn~5933fc84/) de [pwn.college](https://pwn.college), un entraînement pour débutants à la lecture de programmes Linux et aux bogues mémoire simples.

**Dojo en ligne :** <https://pwn.college/intro-re-pwn-fr~45633f88/>

Ce dépôt ne contient ni les programmes des défis, ni leurs vérifications : chaque défi est importé du dojo d'origine `intro-re-pwn~5933fc84`, avec le même environnement et les mêmes flags. Seuls les textes affichés par pwn.college sont traduits : noms et descriptions du dojo, des modules et des défis, leçons des modules.

## Source et crédits

- Contenu d'origine : dépôt [`Ragnar-Security/intro-re-pwn-dojo`](https://github.com/Ragnar-Security/intro-re-pwn-dojo) (UMD Cybersecurity Club), commit `76ab15cc2683fcc5c3f364f3c3440ab5cf115812`. Tout le mérite du contenu revient à ses auteurs.
- Le dépôt d'origine ne déclare pas de licence. Cette traduction est faite à titre bénévole et non commercial, avec attribution ; elle sera retirée ou modifiée à la demande des auteurs.

## Limites

- Les modules `first-memory-bug` et `format-strings` ne sont pas traduits : ils sont importés en bloc depuis le dojo d'origine (voir `dojo.yml`) et s'affichent en anglais.
- Les fichiers placés dans `/challenge` (programmes, messages affichés, fichier `README.md` d'indices de chaque défi) viennent du dojo d'origine et restent en anglais.

## Contenu

- `dojo.yml` : déclaration du dojo et de ses huit modules, dont six traduits.
- Un dossier par module traduit, avec `module.yml` (nom, description, leçons, défis importés) et un sous-dossier par défi contenant `DESCRIPTION.md`.
- [GLOSSAIRE.md](GLOSSAIRE.md) : termes techniques et règles de style.
- `verifier.py` : contrôles automatiques.

## Installation sur pwn.college

1. Pousser ce dépôt sur GitHub (branche `main`, dojo à la racine).
2. Sur pwn.college, ouvrir `/dojos/create`. Le formulaire fournit une clé de déploiement.
3. Si le dépôt est privé, ajouter cette clé en lecture seule dans `Settings > Deploy keys` du dépôt, sans recharger le formulaire entre-temps (chaque rechargement génère une nouvelle clé).
4. Renseigner le dépôt au format `propriétaire/dépôt` et valider. Un compte non administrateur peut créer un dojo par jour.
5. Après un push, utiliser le bouton **Update** de la page d'administration du dojo.

Le dojo est déclaré `type: public` : il apparaît dans la liste des dojos communautaires. Son adresse contient un suffixe attribué par pwn.college à la création (ici `intro-re-pwn-fr~45633f88`).

## Contrôles

`python3 verifier.py` compare la traduction au dépôt d'origine cloné dans `sources/upstream` (dossier ignoré par git) : structure, imports, blocs de code, code en ligne, liens, typographie. `python3 verifier.py --corriger` pose les espaces insécables.
