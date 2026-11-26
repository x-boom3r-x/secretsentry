# How I built SecretSentry

This is the process, in the order I did it. I write it once in English and then again in French.

---

## Part 1 - English

### 1. The idea

I wanted a small project for my security course that I could also really use. The idea came from a class about API keys leaked in public repositories. I decided to write a scanner that looks for secrets in text files.

I fixed two rules for myself from the start:

- no external library, only the Python standard library, so the project is easy to run anywhere;
- keep the code small enough that I can explain every line.

### 2. The first version

My first version was one file with the patterns written directly in the code. It worked but it was not practical. Every time I wanted to add a new key format I had to edit the Python file, and the file became messy.

I also had a problem with the output. At the beginning I printed the whole matching line. That means the tool was writing the secret in clear in the terminal, which is exactly what a secret scanner should not do.

So I changed two things: I moved the rules to a JSON file and I masked the value.

### 3. Moving the rules to JSON

I created `rules.json`. Each rule has a name, a severity and a regular expression. In `scanner.py` I read the file with the `json` module and I compile each pattern with `re.compile`.

I did it this way because it is easy to add a rule without touching the Python code. It also makes the project easier to read: the detection logic and the data are separated.

One detail: for the generic password rule, the whole match includes the variable name and the quotes. I did not want that. So I added an optional `capture` field. When it is present, the tool reports only that group. For example `password = "abc12345"` reports `abc12345` and not the full line.

### 4. Adding the entropy check

Some secrets do not match a known pattern. A random API key can be just 32 random characters. For this case I added a Shannon entropy check.

The formula I used is:

```text
H = - sum(p * log2(p))
```

where `p` is the frequency of each character in the token. A normal word has a low entropy because some letters come back often. A random string has a higher entropy because the characters are more evenly distributed.

I look for tokens of at least 20 characters from the set `A-Za-z0-9+/=_-` and I keep the ones with an entropy of 4.0 or more. The threshold is a command line option, so I can change it.

This part took me the most time. At the beginning I had many false positives because normal long words and URLs were also detected. I raised the minimum length to 20 and I skip any token that already matched a rule. It is still not perfect but it is much better.

### 5. Masking the result

The function `mask` keeps the first four and the last four characters and replaces the middle with stars. If the value is shorter than eight characters it shows only stars.

I did this so the terminal and the logs do not contain the secret in clear. It is a small detail but it matters for a security tool.

### 6. Avoiding duplicates

At first the same secret could be reported twice: once by a specific rule and once by the entropy check. To fix this I keep the spans of the parts of the line that already matched, and I skip any new match that overlaps them.

I also sort the rules by severity before applying them, so when a high severity rule and a medium rule overlap, the high one wins. For example the GitHub token is not reported again as a generic password.

### 7. Skipping the wrong files

The tool was crashing on images and other binary files. I added `is_text_file`: it reads the first 2 KB, checks for a null byte and tries to decode the content as UTF-8. If it fails, the file is skipped.

I also skip folders like `.git`, `node_modules`, `venv` and I ignore files bigger than 1 MB, because scanning a whole dependency folder is slow and not useful.

### 8. Tests

I wrote the tests with `unittest` because it is already in Python, so I did not need to install pytest. Each test creates a temporary file, writes a small text and checks the result.

The six tests are:

- a fake AWS key is detected;
- a fake GitHub token is detected;
- a private key header is detected;
- a clean file returns nothing;
- the mask function returns the right value;
- the entropy of a random string is above 3.0.

I run them with:

```bash
python -m unittest discover -s tests
```

### 9. Time and problems

The whole thing took me about three evenings, maybe 7 or 8 hours. The regex part was fast. The entropy part and the duplicates took the longest. The Windows paths were also a small problem at the beginning because the backslash is special in regex, so I had to be careful with the exclude patterns.

### 10. What I would do next

The biggest missing feature is the git history. A secret can be in an old commit even if it is not in the current file. I would run `git log -p` and scan the diff. After that I would add a baseline file and a SARIF output, so the tool can be used as a GitHub Action.

---

## Part 2 - Français

### 1. L'idée

Je voulais un petit projet pour mon cours de sécurité que je pourrais aussi utiliser vraiment. L'idée vient d'un cours sur les clés API qui fuient dans les dépôts publics. J'ai décidé d'écrire un scanner qui cherche les secrets dans les fichiers texte.

Je me suis fixé deux règles dès le début :

- aucune bibliothèque externe, seulement la bibliothèque standard de Python, pour que le projet soit facile à lancer n'importe où ;
- garder le code assez petit pour pouvoir expliquer chaque ligne.

### 2. La première version

Ma première version était un seul fichier avec les motifs écrits directement dans le code. Ça marchait mais ce n'était pas pratique. À chaque fois que je voulais ajouter un format de clé je devais modifier le fichier Python, et le fichier devenait fouillis.

J'avais aussi un problème avec l'affichage. Au début j'affichais toute la ligne qui matchait. Ça veut dire que l'outil écrivait le secret en clair dans le terminal, ce qui est exactement ce qu'un scanner de secrets ne doit pas faire.

J'ai donc changé deux choses : j'ai mis les règles dans un fichier JSON et j'ai masqué la valeur.

### 3. Mettre les règles dans un JSON

J'ai créé `rules.json`. Chaque règle a un nom, une sévérité et une expression régulière. Dans `scanner.py` je lis le fichier avec le module `json` et je compile chaque motif avec `re.compile`.

J'ai fait comme ça parce que c'est facile d'ajouter une règle sans toucher au code Python. Ça rend aussi le projet plus lisible : la logique de détection et les données sont séparées.

Un détail : pour la règle mot de passe générique, le match complet contient le nom de la variable et les guillemets. Je ne voulais pas ça. J'ai donc ajouté un champ optionnel `capture`. Quand il est présent, l'outil affiche seulement ce groupe. Par exemple `password = "abc12345"` affiche `abc12345` et pas toute la ligne.

### 4. Ajouter la vérification d'entropie

Certains secrets ne correspondent à aucun motif connu. Une clé API aléatoire peut être juste 32 caractères au hasard. Pour ce cas j'ai ajouté une vérification d'entropie de Shannon.

La formule que j'ai utilisée est :

```text
H = - somme(p * log2(p))
```

où `p` est la fréquence de chaque caractère dans le token. Un mot normal a une entropie basse parce que certaines lettres reviennent souvent. Une chaîne aléatoire a une entropie plus haute parce que les caractères sont mieux répartis.

Je cherche les tokens d'au moins 20 caractères dans l'ensemble `A-Za-z0-9+/=_-` et je garde ceux qui ont une entropie de 4.0 ou plus. Le seuil est une option de la ligne de commande, donc je peux le changer.

C'est la partie qui m'a pris le plus de temps. Au début j'avais beaucoup de faux positifs parce que les longs mots normaux et les URL étaient aussi détectés. J'ai monté la longueur minimale à 20 et j'ignore tout token qui a déjà matché une règle. Ce n'est toujours pas parfait mais c'est beaucoup mieux.

### 5. Masquer le résultat

La fonction `mask` garde les quatre premiers et les quatre derniers caractères et remplace le milieu par des étoiles. Si la valeur fait moins de huit caractères elle n'affiche que des étoiles.

J'ai fait ça pour que le terminal et les logs ne contiennent pas le secret en clair. C'est un petit détail mais il compte pour un outil de sécurité.

### 6. Éviter les doublons

Au début le même secret pouvait être signalé deux fois : une fois par une règle précise et une fois par la vérification d'entropie. Pour corriger ça je garde les positions des parties de la ligne qui ont déjà matché, et j'ignore tout nouveau match qui les chevauche.

Je trie aussi les règles par sévérité avant de les appliquer, comme ça quand une règle haute et une règle moyenne se chevauchent, c'est la haute qui gagne. Par exemple le token GitHub n'est pas signalé une deuxième fois comme mot de passe générique.

### 7. Ignorer les mauvais fichiers

L'outil plantait sur les images et les autres fichiers binaires. J'ai ajouté `is_text_file` : il lit les 2 premiers Ko, vérifie s'il y a un octet nul et essaie de décoder le contenu en UTF-8. Si ça échoue, le fichier est ignoré.

J'ignore aussi les dossiers comme `.git`, `node_modules`, `venv` et les fichiers de plus de 1 Mo, parce que scanner tout un dossier de dépendances c'est lent et pas utile.

### 8. Les tests

J'ai écrit les tests avec `unittest` parce qu'il est déjà dans Python, donc je n'avais pas besoin d'installer pytest. Chaque test crée un fichier temporaire, écrit un petit texte et vérifie le résultat.

Les six tests sont :

- une fausse clé AWS est détectée ;
- un faux token GitHub est détecté ;
- un en-tête de clé privée est détecté ;
- un fichier propre ne retourne rien ;
- la fonction de masquage retourne la bonne valeur ;
- l'entropie d'une chaîne aléatoire est au-dessus de 3.0.

Je les lance avec :

```bash
python -m unittest discover -s tests
```

### 9. Temps et problèmes

Le tout m'a pris environ trois soirées, peut-être 7 ou 8 heures. La partie regex a été rapide. La partie entropie et les doublons ont pris le plus de temps. Les chemins Windows ont aussi été un petit problème au début parce que l'antislash est spécial en regex, donc j'ai dû faire attention avec les motifs d'exclusion.

### 10. Ce que je ferais ensuite

La plus grosse fonctionnalité manquante c'est l'historique git. Un secret peut être dans un vieux commit même s'il n'est plus dans le fichier actuel. Je lancerais `git log -p` et je scannerais le diff. Après ça j'ajouterais un fichier baseline et une sortie SARIF, pour que l'outil puisse être utilisé comme GitHub Action.
