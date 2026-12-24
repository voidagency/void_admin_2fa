# void_admin_2fa

Double authentification (TOTP) obligatoire pour les rôles du back-office d'un
site Drupal vactory. Paquet Composer `voidagency/void_admin_2fa`, installé par
site, sans changement du profil `vactory_starter_kit`.

Il s'appuie sur [tfa](https://www.drupal.org/project/tfa) 1.x (stable) et
impose ses réglages ; il ferme les connexions qui contournent tfa.

## Ce que fait le module

| Point | Comportement |
|---|---|
| Réglages tfa | Imposés (override de `tfa.settings`) : activé, rôles requis, TOTP + codes de secours, pas de navigateur de confiance, profil de chiffrement du module. Le formulaire de tfa n'a plus d'effet ; la case « activé » ne peut plus être décochée (tfa effacerait le second facteur de tous les comptes). |
| Permissions | `admin tfa settings` et `disable own tfa` retirées de tous les rôles (à chaque enregistrement d'un rôle). `setup own tfa` donnée aux rôles requis. |
| Enrôlement | Un compte d'un rôle requis sans application TOTP est renvoyé vers `/user/{uid}/security/tfa` ; seules l'enrôlement, la déconnexion et la page d'aide restent ouvertes. |
| Connexions hors tfa | Toute connexion d'un compte 2FA qui ne passe pas par le formulaire de tfa (ou son lien de connexion unique) est fermée : formulaire du cœur affiché par l'espace privé, lien `vactory_login_token`, SSO, Face ID… Retour vers `/tfa/login`. |
| JSON | `/user/login?_format=json` : 403 (tfa), quelle que soit l'écriture de `_format` (`?.format`, `?%2Eformat`, `?+_format`, `?_%66ormat` : PHP les ramène à `_format`). `/user/password?_format=json` : même réponse vide qu'à l'ordinaire, mais aucun mail pour un compte 2FA. |
| OAuth | Pas de jeton pour un compte 2FA par les grants `password`, `apikey`, `faceid` ni par `/oauth/one-time-token`. `authorization_code`, `refresh_token`, `client_credentials` restent ouverts. Les bearer externes (`X-Auth-Provider: keycloak`, `facebook`, `google`) et la clé d'API (`apikey`) n'authentifient pas un compte 2FA. |
| Lien de réinitialisation | Projets découplés (`BASE_FRONTEND_URL`) : un compte 2FA reçoit le lien du cœur (`/user/reset/…`, pris en charge par tfa), pas celui du front. |
| Page d'aide | `/securite/double-authentification` (publique, fr/ar/en), liée depuis la connexion et l'enrôlement. |
| Thème | Pages tfa et page d'aide dans le thème d'administration, même pour un anonyme. |

## Installation sur un site

Un seul module pour tout le parc, livré en paquet Composer à versions
taguées : ne pas le copier ni le modifier par projet. Tout ce qui varie d'un
site à l'autre se règle dans `settings.php`.

1. **Composer** (dépôt du projet), version exacte, jamais une branche :

   ```sh
   # Tant que le paquet n'est pas sur Packagist :
   composer config repositories.void_admin_2fa vcs https://github.com/voidagency/void_admin_2fa
   composer require voidagency/void_admin_2fa:1.0.0-beta1
   ```

   tfa, key, encrypt et real_aes viennent avec. Le module s'installe dans
   `modules/contrib/void_admin_2fa` (chemin attendu par ses traductions fr/ar).
   Montée de version : changer la version exacte puis
   `composer update voidagency/void_admin_2fa`.

2. **Clé de chiffrement**, une par site **et** par environnement (préprod,
   prod), jamais dans le dépôt ni dans la config :

   ```sh
   openssl rand -base64 32
   ```

   La placer dans la variable d'environnement `TFA_ENCRYPTION_KEY` du serveur
   web / PHP-FPM **et** de Drush (cron, `drush uli`) : variable du service
   (Easypanel, `environment:` Docker), `env[TFA_ENCRYPTION_KEY]` du pool
   PHP-FPM sur cPanel, ou `.env` chargé par le projet. Option fichier, hors
   de la racine web :

   ```php
   $settings['void_admin_2fa']['key_file'] = '/chemin/hors/webroot/tfa.key';
   ```

   Changer la clé rend illisibles les secrets enregistrés : chaque compte doit
   être réinitialisé (`drush tfa:reset-user --name=…`) et s'enrôler à nouveau.

3. **`settings.php`** (tout est facultatif) :

   ```php
   $settings['void_admin_2fa'] = [
     // Rôles du site en plus de administrator, master, super_administrator,
     // webmaster.
     'required_roles' => ['seo_manager'],
     // Comptes de service sans accès au back-office (clé d'API du live
     // edit…), par nom ou uid. Un compte listé qui a un accès back-office
     // reste soumis à la 2FA (avertissement au journal et au rapport d'état).
     'exempt_accounts' => ['api_live_edit'],
     // Avant enrôlement : 3 connexions au plus, pendant 7 jours au plus à
     // partir de la première. Au-delà, connexion refusée jusqu'à une
     // réinitialisation par un administrateur.
     'grace_logins' => 3,
     'grace_days' => 7,
     // Routes de connexion SSO dont le fournisseur vérifie déjà un second
     // facteur : décision par site, vide par défaut.
     'trusted_login_routes' => [],
     // Contact affiché sur la page d'aide (appareil perdu).
     'support_contact' => 'support@exemple.ma',
   ];
   ```

4. **Activer** : `drush en void_admin_2fa`.

5. **Vérifications** :
   - rapport d'état (`/admin/reports/status`) : « Two-factor authentication
     key : Available », rôles et comptes exemptés attendus, pas
     d'avertissement d'exemption ;
   - `drush ev "var_dump(\Drupal::config('tfa.settings')->get('enabled'));"`
     affiche `true` ;
   - connexion d'un compte administrateur : renvoi vers l'enrôlement,
     QR code scanné, code accepté, codes de secours affichés ;
   - déconnexion puis connexion : le code est demandé ;
   - `/securite/double-authentification` s'affiche sans être connecté ;
   - compte front (OAuth du front, espace privé) : connexion inchangée ;
   - compte de service exempté : jeton `apikey` toujours délivré.

## Appareil perdu

1. Code de secours (donné à la fin de l'enrôlement).
2. Sinon, un administrateur ayant « administer tfa for other users » le
   réinitialise depuis le compte de la personne, ou :
   `drush tfa:reset-user --name=identifiant`. La personne s'enrôle à nouveau
   à sa prochaine connexion.

Personne ne peut désactiver son propre second facteur.

## Limites connues

- Un `$config['tfa.settings']` dans `settings.php` passe avant le module.
- Les jetons OAuth émis avant l'installation restent valides jusqu'à leur
  expiration (refresh compris).
- Un compte sans rôle requis n'est pas concerné, même s'il a des permissions
  d'administration : l'obligation suit les rôles (`required_roles`).

## Tests

Kernel et Unit dans `tests/` (groupe `void_admin_2fa`). Les tests OAuth
utilisent les modules du profil (`vactory_api_key_auth`,
`vactory_oauth_apikey`, classes de `vactory_decoupled`).
