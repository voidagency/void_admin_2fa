# Tests de bout en bout de void_admin_2fa

Playwright (`@playwright/test` 1.64.1). Adresse du site et commande drush
passées par variables ; aucun secret dans le dépôt.

## Lancer

Sur un site où le module est actif (clé `TFA_ENCRYPTION_KEY` en place) :

```sh
E2E_BASE_URL=https://site.ddev.site E2E_DRUSH="ddev drush" tests/e2e/run.sh
# Un seul scénario :
E2E_BASE_URL=… E2E_DRUSH=… tests/e2e/run.sh specs/flood.spec.ts
```

`run.sh` crée les comptes de test, un rôle de test pour l'administrateur
(`administer users`, `administer tfa for other users`), lit les seuils de flood
du site, vide les compteurs des comptes de test, puis supprime comptes et rôle
à la fin (`E2E_KEEP=1` pour les garder). Les mots de passe des comptes sont
tirés au sort par le site (`drush php:eval`) et lus sur la sortie de drush :
aucun mot de passe ne passe en argument d'une commande (visible par `ps` et
dans l'historique du shell), ni n'est affiché ou écrit. Playwright les reçoit
par l'environnement de son seul processus. Variables facultatives :
`E2E_PATH_PREFIX` (ex. `/fr`), `E2E_OUTPUT_DIR`, `E2E_REPORT_DIR`.

Les secrets TOTP sont lus sur la page d'enrôlement (champ du secret à côté du
QR code) et les codes calculés dans le test (`lib/totp.ts`, RFC 6238). Pas de
trace ni de vidéo : elles garderaient mots de passe et secrets ; captures
seulement. Mots de passe et codes de secours sont saisis par `fillSecret`
(`lib/twofa.ts`) : `fill()` les recopierait dans le message d'erreur d'une
saisie en échec, donc dans le journal et le rapport.

## Scénarios

| Fichier | Scénario |
|---|---|
| `existing-account.spec.ts` | Compte webmaster jamais enrôlé : grâce (bandeau, 403 sur l'administration, page du compte permise), enrôlement, codes de secours (avertissement, case obligatoire), reconnexion avec code, mauvais code refusé, code de secours accepté une seule fois. |
| `new-account.spec.ts` | Compte webmaster créé par l'administrateur (`/admin/people/create`), première connexion, enrôlement, reconnexion avec code. |
| `reset-recovery.spec.ts` | Compte enrôlé remis à zéro par l'administrateur : connexion refusée, lien de récupération délivré (opération du compte), enrôlement, lien inutilisable une 2e fois, reconnexion, date de récupération affichée. |
| `front-account.spec.ts` | Compte sans rôle soumis : connexion sans code. |
| `flood.spec.ts` | Flood du cœur sur les mots de passe (seuil `user.flood`) ; flood de tfa sur les codes : blocage du compte au code, depuis un autre navigateur aussi, mot de passe toujours accepté. |

Chaque scénario attend une fenêtre TOTP neuve avant une connexion (tfa refuse
un code déjà accepté) : compter 30 à 60 s par connexion.

Le compte administrateur des scénarios est enrôlé par `global-setup.ts`.
D'autres suites de tests qui se connectent par `drush uli` avec un compte
soumis se voient demander un code : leur compte doit être hors des rôles
soumis, ou enrôlé avec un secret connu de l'outil.
