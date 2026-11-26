# SecretSentry

A small command line tool that scans text files for secrets: API keys, tokens, private keys and passwords written directly in the code.

I am a computer science student and I built this as a personal project. It is simple on purpose. I wanted to understand how secret detection works instead of only using an existing tool.

---

## Part 1 - English

### What it does

SecretSentry reads a file or a folder, line by line, and reports the lines that look like they contain a secret. For every finding it prints the file, the line number, the rule that matched and a masked value, so the secret is not shown in clear in the terminal.

There is also an entropy check. Some secrets are just random strings and do not match any known pattern, so I look for long tokens with a high Shannon entropy.

### Why I made it

In class we talked about API keys that people push to public repositories by mistake. I did not want to just install gitleaks and run it. I wanted to write the rules and the entropy check myself, even if the result is much smaller than the real tools. I also use it on my own folders before pushing them.

### How to run it

Only Python 3.9 or newer is needed. There is no external dependency.

```bash
python main.py .
python main.py demo
python main.py demo --json
python main.py . --exclude "tests/.*"
```

The exit code is `0` when nothing is found and `1` when at least one finding is reported, so it can be used in a script or a hook.

### Example

```text
demo\config.example.py:2  [high] aws-access-key  ->  AKIA************FAKE
demo\config.example.py:3  [high] github-token  ->  ghp_********************************7890
demo\config.example.py:4  [medium] generic-password  ->  Supe******t123
demo\config.example.py:5  [medium] url-with-credentials  ->  post*****************er2@

4 finding(s).
```

The file in `demo/` is fake. I put it there only to show the output.

### The rules

The rules are in `rules.json`. A rule is just a name, a severity and a regular expression. To add one I only add an object in the file. I already put a few common cases: AWS access key, GitHub token, Google API key, Stripe secret key, Slack token, private key header, JWT, generic password assignment and URL with credentials.

Some rules use a capture group, so the tool reports only the value and not the whole line.

### How it works

1. Walk through the files and skip binary files, `.git`, `node_modules`, `venv` and similar folders.
2. For every line, apply the regular expressions.
3. When two rules match the same part of a line, keep only the most severe one.
4. For the remaining long tokens, compute the Shannon entropy and keep the ones above the threshold (4.0 by default).
5. Mask the value and print it.

### What it does not do

- It does not scan the git history yet, only the files on the disk.
- It can produce false positives, especially with the generic password rule.
- It only reads text files smaller than 1 MB.
- It does not send anything anywhere. Everything stays local.

### Tests

```bash
python -m unittest discover -s tests
```

I wrote six small tests: one for the AWS key, one for the GitHub token, one for the private key, one for a clean file, one for the mask function and one for the entropy.

### What I want to add later

- scan the git history with `git log -p`
- a baseline file to ignore findings I already accepted
- a SARIF output for GitHub code scanning
- a pre-commit hook

---

## Part 2 - Français

### Ce que ça fait

SecretSentry lit un fichier ou un dossier, ligne par ligne, et signale les lignes qui ressemblent à un secret. Pour chaque résultat il affiche le fichier, le numéro de ligne, la règle qui a matché et une valeur masquée, pour ne pas afficher le secret en clair dans le terminal.

Il y a aussi une vérification d'entropie. Certains secrets sont juste des chaînes aléatoires et ne correspondent à aucun motif connu, donc je cherche les longs tokens avec une forte entropie de Shannon.

### Pourquoi je l'ai fait

En cours on a parlé des clés API que les gens poussent par erreur sur des dépôts publics. Je ne voulais pas juste installer gitleaks et le lancer. Je voulais écrire les règles et la vérification d'entropie moi-même, même si le résultat est beaucoup plus petit que les vrais outils. Je l'utilise aussi sur mes propres dossiers avant de les pousser.

### Comment le lancer

Il faut seulement Python 3.9 ou plus. Il n'y a aucune dépendance externe.

```bash
python main.py .
python main.py demo
python main.py demo --json
python main.py . --exclude "tests/.*"
```

Le code de sortie est `0` quand rien n'est trouvé et `1` quand il y a au moins un résultat, donc on peut l'utiliser dans un script ou un hook.

### Exemple

```text
demo\config.example.py:2  [high] aws-access-key  ->  AKIA************FAKE
demo\config.example.py:3  [high] github-token  ->  ghp_********************************7890
demo\config.example.py:4  [medium] generic-password  ->  Supe******t123
demo\config.example.py:5  [medium] url-with-credentials  ->  post*****************er2@

4 finding(s).
```

Le fichier dans `demo/` est faux. Je l'ai mis là seulement pour montrer la sortie.

### Les règles

Les règles sont dans `rules.json`. Une règle, c'est juste un nom, une sévérité et une expression régulière. Pour en ajouter une j'ajoute un objet dans le fichier. J'ai déjà mis quelques cas courants : clé AWS, token GitHub, clé Google API, clé Stripe, token Slack, en-tête de clé privée, JWT, mot de passe générique et URL avec identifiants.

Certaines règles utilisent un groupe de capture, comme ça l'outil affiche seulement la valeur et pas toute la ligne.

### Comment ça marche

1. Je parcours les fichiers et j'ignore les binaires, `.git`, `node_modules`, `venv` et les dossiers du même genre.
2. Pour chaque ligne, j'applique les expressions régulières.
3. Quand deux règles matchent la même partie d'une ligne, je garde seulement la plus sévère.
4. Pour les longs tokens qui restent, je calcule l'entropie de Shannon et je garde ceux au-dessus du seuil (4.0 par défaut).
5. Je masque la valeur et je l'affiche.

### Ce que ça ne fait pas

- Il ne scanne pas encore l'historique git, seulement les fichiers sur le disque.
- Il peut produire des faux positifs, surtout avec la règle mot de passe générique.
- Il ne lit que les fichiers texte de moins de 1 Mo.
- Il n'envoie rien nulle part. Tout reste en local.

### Tests

```bash
python -m unittest discover -s tests
```

J'ai écrit six petits tests : un pour la clé AWS, un pour le token GitHub, un pour la clé privée, un pour un fichier propre, un pour la fonction de masquage et un pour l'entropie.

### Ce que je veux ajouter plus tard

- scanner l'historique git avec `git log -p`
- un fichier baseline pour ignorer les résultats déjà acceptés
- une sortie SARIF pour GitHub code scanning
- un hook pre-commit

---

## Files

```text
main.py              command line entry point
scanner.py           the scan logic
rules.json           the detection rules
tests/               unit tests
demo/                a fake file used for the example
docs/PROCESS.md      how I built it, step by step
```
