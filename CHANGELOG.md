# Changelog

Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions
[SemVer](https://semver.org/lang/fr/).

## [1.0.0-beta1] - Unreleased

### Ajouté
- Double authentification TOTP (tfa 1.x) obligatoire pour les rôles
  administrator, master, super_administrator, webmaster et les rôles listés
  par le site (`$settings['void_admin_2fa']['required_roles']`).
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
- Fermeture des connexions hors tfa (formulaire du cœur sur une autre route,
  liens de connexion, SSO, Face ID) ; exceptions SSO par site
  (`trusted_login_routes`).
- Pas de jeton OAuth pour un compte 2FA par les grants `password`, `apikey`,
  `faceid` ni par `/oauth/one-time-token` ; clé d'API et bearer externes
  (keycloak, facebook, google) refusés pour ces comptes.
- `/user/password?_format=json` n'envoie pas de mail à un compte 2FA.
- Lien de réinitialisation du cœur (pris en charge par tfa) pour les comptes
  2FA des sites découplés.
- Comptes de service exemptés par liste (`exempt_accounts`), seulement sans
  accès au back-office ; sinon avertissement au journal et au rapport d'état.
- Clé AES-256 par variable d'environnement `TFA_ENCRYPTION_KEY` ou fichier
  (`key_file`) ; aucune connexion d'un compte 2FA sans clé valide.
- Page d'aide publique `/securite/double-authentification` (fr, ar, en) : toute application TOTP, exemples Microsoft et Google Authenticator.
- Pages tfa et page d'aide dans le thème d'administration.
- Parcours navigateur Playwright (`tests/e2e`) : compte existant, nouveau
  compte, remise à zéro et récupération, compte front, flood.
