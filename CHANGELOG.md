# Changelog

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions
[SemVer](https://semver.org/lang/fr/).

## [Unreleased]

### Corrigé
- Intégration de Persistent Login (« se souvenir de moi ») : les sessions
  rouvertes par son cookie suivent les mêmes règles que les connexions
  interactives. Pour un compte soumis, la session rouverte est fermée et
  renvoyée au formulaire de connexion (le formulaire du code de TFA n'a pas
  de case « se souvenir de moi ») ; elle ne compte pas de connexion de grâce.
  Les jetons Persistent Login du compte sont supprimés à l'enrôlement, à la
  remise à zéro du second facteur et à l'utilisation d'un lien de
  récupération. Sans Persistent Login, rien ne change.

## [1.0.0-beta1] - 2026-12-25

### Ajouté
- Double authentification TOTP (TFA 1.x) obligatoire pour des rôles choisis :
  rôles d'administration courants par défaut, configurables
  (`required_roles`, `required_roles_override`).
- Réglages tfa imposés (override) ; la case « activé » du formulaire tfa ne
  peut plus être décochée ; permissions `admin tfa settings` et
  `disable own tfa` retirées ; personne ne désactive son propre second facteur.
- Premier enrôlement par l'utilisateur lui-même ; grâce de 3 connexions,
  7 jours au plus après la première (`grace_logins`, `grace_days`), sans
  accès sensible (permissions `restrict access`, administration des comptes,
  rôles, permissions, modules, config, thèmes) ni changement de sa propre
  adresse e-mail.
- Après une remise à zéro d'un compte déjà enrôlé : pas de nouvelle grâce ;
  récupération par un lien à usage unique (24 h, `recovery_link_hours`)
  délivré par un administrateur (`administer users`, jamais pour soi) ou par
  `drush void-admin-2fa:recovery-link`, qui n'ouvre que l'enrôlement.
- Journal `void_admin_2fa` des enrôlements, remises à zéro, connexions de
  grâce et récupérations (compte, auteur, heure, IP) ; dates d'enrôlement et
  de dernière récupération montrées au titulaire. Aucun mail.
- Codes de secours : avertissement et case de confirmation obligatoire ;
  nombre de codes restants sur la page 2FA du compte.
- Rôles soumis : `required_roles`, `required_roles_override` (administrator
  toujours soumis), `authenticated`/`anonymous` sans effet ; compte 1
  toujours soumis ; rapport d'état des rôles à examiner.
- Fermeture des connexions qui ne passent pas par TFA ; exceptions par site
  pour les connexions dont le fournisseur vérifie un second facteur
  (`trusted_login_routes`).
- Intégrations optionnelles : pas de jeton OAuth (simple_oauth) pour un
  compte 2FA par les grants `password`, `apikey`, `faceid` ni par une route de
  jeton à usage unique ; clé d'API et jetons externes refusés pour ces
  comptes.
- La demande de mot de passe JSON n'envoie pas de mail à un compte 2FA.
- Lien de réinitialisation du cœur (pris en charge par tfa) pour les comptes
  2FA des sites découplés.
- Comptes de service exemptés par liste (`exempt_accounts`), seulement sans
  accès au back-office ; sinon avertissement au journal et au rapport d'état.
- Clé AES-256 par variable d'environnement `TFA_ENCRYPTION_KEY` ou fichier
  (`key_file`) ; aucune connexion d'un compte 2FA sans clé valide.
- Page d'aide publique `/securite/double-authentification` (fr, ar, en) :
  toute application TOTP, exemples Microsoft et Google Authenticator.
- Pages tfa et page d'aide dans le thème d'administration.
- Tests de bout en bout Playwright (`tests/e2e`) : compte existant, nouveau
  compte, remise à zéro et récupération, compte non soumis, flood.

### Modifié
- Flood des codes imposé : 5 codes faux par heure et par compte, quelle que
  soit l'adresse IP (TFA : 6 en 5 minutes). Codes TOTP et codes de secours
  comptés ensemble. Valeurs enregistrées aussi par une mise à jour
  (`drush updatedb`) ; une surcharge `$config['tfa.settings']` dans
  `settings.php` passe toujours avant.

- Traductions française et arabe complètes : toutes les chaînes du module,
  les chaînes de TFA affichées pendant la connexion, l'enrôlement, les codes
  de secours et la remise à zéro, la configuration de TFA (mails, texte
  d'aide) ; pluriels arabes à six formes. Import automatique par locale à
  l'installation du module ou à l'ajout de la langue, quel que soit le
  dossier du module. Sites déjà installés : `drush locale:check` puis
  `drush locale:update`.
- Texte d'aide de TFA (`help_text`) : celui de TFA, traduit par locale, au
  lieu d'un texte français pour toutes les langues ; une mise à jour
  (`drush updatedb`) le rétablit sur les sites déjà installés.

### Corrigé
- Accès sensible refusé pendant la grâce : la page 403 dit pourquoi et donne
  le lien de configuration de la double authentification et celui de la page
  d'aide, au lieu d'un 403 sans explication. Toujours 403 ; simple 403 en JSON
  et AJAX.
- Page du lien de récupération dans le thème d'administration, comme les
  pages de TFA et la page d'aide.
- `tests/e2e/run.sh` : mots de passe des comptes de test tirés au sort par le
  site et lus sur la sortie de drush, plus passés en argument de
  `drush user:create`. Seuil de flood des codes lu avec l'option
  `--include-overridden` de drush (l'option employée n'existait pas : le
  seuil par défaut était toujours pris).
