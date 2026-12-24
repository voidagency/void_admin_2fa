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
- Avant enrôlement : 3 connexions au plus, pendant 7 jours au plus
  (`grace_logins`, `grace_days`), limitées à l'enrôlement.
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
- Page d'aide publique `/securite/double-authentification` (fr, ar, en).
- Pages tfa et page d'aide dans le thème d'administration.
